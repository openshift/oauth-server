package oauthserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	userapi "github.com/openshift/api/user/v1"
	usercache "github.com/openshift/library-go/pkg/oauth/usercache"
	"io"
	"k8s.io/apimachinery/pkg/types"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	fakekube "k8s.io/client-go/kubernetes/fake"
	"k8s.io/component-base/metrics/legacyregistry"

	configv1 "github.com/openshift/api/config/v1"
	oauthv1 "github.com/openshift/api/oauth/v1"
	osinv1 "github.com/openshift/api/osin/v1"
	fakeoauthclient "github.com/openshift/client-go/oauth/clientset/versioned/fake"
	fakeuserclient "github.com/openshift/client-go/user/clientset/versioned/fake"
	userinformer "github.com/openshift/client-go/user/informers/externalversions"
	bootstrap "github.com/openshift/library-go/pkg/authentication/bootstrapauthenticator"
	"github.com/openshift/library-go/pkg/config/helpers"

	metrics "github.com/openshift/oauth-server/pkg/prometheus"
	"github.com/openshift/oauth-server/pkg/server/headers"
	"github.com/openshift/oauth-server/pkg/server/session"
	"github.com/openshift/oauth-server/pkg/userregistry/identitymapper"
)

const reloadTestClientName = "my_client"

var reloadTestAuthorizeURL = "/oauth/authorize?client_id=" + reloadTestClientName +
	"&response_type=code"

// disabledBootstrapUser keeps the bootstrap IdP out of the test servers.
type disabledBootstrapUser struct{}

var _ bootstrap.BootstrapUserDataGetter = disabledBootstrapUser{}

func (disabledBootstrapUser) IsEnabled() (bool, error) { return false, nil }

func (disabledBootstrapUser) Get() (*bootstrap.BootstrapUserData, bool, error) {
	return nil, false, nil
}

func denyAllProvider(name string) osinv1.IdentityProvider {
	return osinv1.IdentityProvider{
		Name:          name,
		UseAsLogin:    true,
		MappingMethod: string(identitymapper.MappingMethodClaim),
		Provider: runtime.RawExtension{
			Object: &osinv1.DenyAllPasswordIdentityProvider{
				TypeMeta: metav1.TypeMeta{
					APIVersion: osinv1.GroupVersion.String(),
					Kind:       "DenyAllPasswordIdentityProvider",
				},
			},
		},
	}
}

// newReloadTestConfig returns an OsinServerConfig with the given login
// providers. The session config is non-nil because password-based login
// requires it.
func newReloadTestConfig(providers ...osinv1.IdentityProvider) *osinv1.OsinServerConfig {
	return &osinv1.OsinServerConfig{
		OAuthConfig: osinv1.OAuthConfig{
			LoginURL:          "/oauth/login",
			IdentityProviders: providers,
			GrantConfig:       osinv1.GrantConfig{Method: osinv1.GrantHandlerAuto},
			SessionConfig:     &osinv1.SessionConfig{},
		},
	}
}

// serializeReloadTestConfig round-trips a config through the same write and
// decode path the reloader uses, so in-memory and file forms compare equal.
func serializeReloadTestConfig(t *testing.T, config *osinv1.OsinServerConfig) []byte {
	t.Helper()
	data, err := helpers.WriteYAML(config, osinv1.Install)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeReloadTestConfig(t *testing.T, path string, config *osinv1.OsinServerConfig) {
	t.Helper()
	if err := os.WriteFile(path, serializeReloadTestConfig(t, config), 0600); err != nil {
		t.Fatal(err)
	}
}

func newTestSessionAuth() session.SessionAuthenticator {
	// the encryption key must be 16, 24, or 32 bytes, the length the
	// gorilla codec accepts, so the login flow can actually issue a cookie
	store := session.NewStore("ssn", false, []byte("test-auth-secret"), []byte("0123456789abcdef0123456789abcdef"))
	return session.NewAuthenticator(store, 10*time.Minute)
}

// newReloadTestServerConfig builds the server config without constructing
// the OAuth mux, for tests that exercise WithOAuth construction itself.
func newReloadTestServerConfig(t *testing.T, initial *osinv1.OsinServerConfig) *OAuthServerConfig {
	client := &oauthv1.OAuthClient{
		ObjectMeta: metav1.ObjectMeta{Name: reloadTestClientName},
		Secret:     "mysecret",
		RedirectURIs: []string{
			"https://www.example.com/callback",
		},
	}
	userClientset := fakeuserclient.NewSimpleClientset()
	// a real API server assigns the metadata UID on create, the fake does
	// not: without it the session stores an empty user UID and every
	// AuthenticateRequest rejects the cookie it issued
	userClientset.PrependReactor("create", "users", func(action clienttesting.Action) (handled bool, obj runtime.Object, err error) {
		create, ok := action.(clienttesting.CreateAction)
		if !ok {
			return false, action.(interface{ GetObject() runtime.Object }).GetObject(), nil
		}
		if user, ok := create.GetObject().(*userapi.User); ok && len(user.UID) == 0 {
			user.UID = types.UID("uid-" + user.Name)
		}
		return false, create.GetObject(), nil
	})
	userInformerFactory := userinformer.NewSharedInformerFactory(userClientset, 30*time.Second)
	// the group informer must run for the group mapper's cache sync wait,
	// which a login through the mux reaches. The informer is registered on
	// first access, so it is taken before Start.
	groupInformer := userInformerFactory.User().V1().Groups()
	// informer registration is lazy: it happens on the first Informer call,
	// so the informer is forced before Start or the factory starts nothing.
	// The ByUser index is what the group mapper reads, added before Start as
	// production does.
	if err := groupInformer.Informer().AddIndexers(cache.Indexers{
		usercache.ByUserIndexName: usercache.ByUserIndexKeys,
	}); err != nil {
		t.Fatal(err)
	}
	informersStop := make(chan struct{})
	t.Cleanup(func() { close(informersStop) })
	userInformerFactory.Start(informersStop)
	for informerType, synced := range userInformerFactory.WaitForCacheSync(informersStop) {
		if !synced {
			t.Fatalf("%s informer cache never synced", informerType)
		}
	}
	kubeClientset := fakekube.NewSimpleClientset()
	oauthClientset := fakeoauthclient.NewSimpleClientset(client)
	deps := &OAuthProcessDependencies{
		KubeClient:                     kubeClientset,
		OAuthClientClient:              oauthClientset.OauthV1().OAuthClients(),
		OAuthClientAuthorizationClient: oauthClientset.OauthV1().OAuthClientAuthorizations(),
		OAuthAuthorizeTokenClient:      oauthClientset.OauthV1().OAuthAuthorizeTokens(),
		OAuthAccessTokenClient:         oauthClientset.OauthV1().OAuthAccessTokens(),
		BootstrapUserDataGetter:        disabledBootstrapUser{},
		// a login-capable IdP provisions users and identities through the
		// identity mapper, so the user clientset must be wired, not only the
		// group informer
		UserClient:                userClientset.UserV1().Users(),
		GroupClient:               userClientset.UserV1().Groups(),
		GroupLister:               userInformerFactory.User().V1().Groups().Lister(),
		IdentityClient:            userClientset.UserV1().Identities(),
		UserIdentityMappingClient: userClientset.UserV1().UserIdentityMappings(),
		GroupInformer:             groupInformer,
	}
	return &OAuthServerConfig{
		ExtraOAuthConfig: ExtraOAuthConfig{
			Process:     deps,
			Options:     initial.OAuthConfig,
			SessionAuth: newTestSessionAuth(),
		},
	}
}

// newReloadTestServer builds a server config whose mux serves the initial
// generation through the swappable handler, the same wiring
// buildHandlerChainForOAuth performs.
func newReloadTestServer(t *testing.T, initial *osinv1.OsinServerConfig) *OAuthServerConfig {
	t.Helper()
	serverConfig := newReloadTestServerConfig(t, initial)
	mux, err := serverConfig.WithOAuth(http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.startingHandler = http.NotFoundHandler()
	serverConfig.oauthHandler = newSwappableHandler(&generation{
		handler:          mux,
		preservedHeaders: headers.List(&initial.OAuthConfig),
	})
	// the reloader swaps the bundle content at the publish point, the same
	// wiring buildHandlerChainForOAuth installs
	serverConfig.idpClientCA = newIDPClientCABundle(nil)
	serverConfig.idpClientCA.set(serverConfig.idpClientCAContent)
	return serverConfig
}

// newReloadTestReloader decodes the initial config from its file form, so the
// reloader baseline matches what a later decode of the same file produces.
func newReloadTestReloader(t *testing.T, serverConfig *OAuthServerConfig, initial *osinv1.OsinServerConfig) (*configReloader, *osinv1.OsinServerConfig) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	return NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded), decoded
}

// newReloadTestServerWithFileSessions builds the initial generation
// through the real candidate constructor, so the serving session store
// holds the file's key material: a login through the mux issues cookies
// the reload flow itself must consume.
func newReloadTestServerWithFileSessions(t *testing.T, initial *osinv1.OsinServerConfig) *OAuthServerConfig {
	t.Helper()
	serverConfig := newReloadTestServerConfig(t, initial)
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := newExtraOAuthConfig(serverConfig.ExtraOAuthConfig.Process, decoded.OAuthConfig)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.ExtraOAuthConfig = *extra
	mux, err := serverConfig.WithOAuth(http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.startingHandler = http.NotFoundHandler()
	serverConfig.oauthHandler = newSwappableHandler(&generation{
		handler:          mux,
		preservedHeaders: headers.List(&initial.OAuthConfig),
	})
	serverConfig.idpClientCA = newIDPClientCABundle(nil)
	serverConfig.idpClientCA.set(serverConfig.idpClientCAContent)
	return serverConfig
}

// loginForSessionCookie completes a password login through the given
// handler and returns the session cookie the generation issued. The
// credentials are the ones of the htpasswd fixture the wired tests use.
func loginForSessionCookie(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/login?then=/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the login form, got %d", rec.Code)
	}
	csrfValue := loginFormCSRFValue(t, rec.Body.String())
	csrfCookie := ""
	for _, c := range rec.Header()["Set-Cookie"] {
		if strings.HasPrefix(c, "csrf=") {
			csrfCookie = strings.Split(c, ";")[0]
		}
	}
	form := url.Values{}
	form.Set("then", "/")
	form.Set("csrf", csrfValue)
	form.Set("username", "user1")
	form.Set("password", "password")
	req := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", csrfCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	for _, c := range rec.Header()["Set-Cookie"] {
		if strings.HasPrefix(c, "ssn=") {
			return strings.Split(c, ";")[0]
		}
	}
	t.Fatalf("the login must issue a session cookie, got %d with cookies %v", rec.Code, rec.Header()["Set-Cookie"])
	return ""
}

func loginFormCSRFValue(t *testing.T, form string) string {
	t.Helper()
	m := regexp.MustCompile(`name="csrf"[^>]*value="([^"]+)"`).FindStringSubmatch(form)
	if m == nil {
		t.Fatal("the login form carries no CSRF token")
	}
	return m[1]
}

// authorizeWithSessionCookie drives the authorize flow through the given
// handler with the session cookie. It reports whether the generation
// consumed the session: an authenticated session reaches the client
// callback with a code, an undecodable cookie falls back to the login
// redirect. A consumed cookie is invalidated by the flow, so each check
// needs a freshly issued one.
func authorizeWithSessionCookie(t *testing.T, h http.Handler, cookie string) bool {
	t.Helper()
	req := httptest.NewRequest("GET", reloadTestAuthorizeURL, nil)
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code == http.StatusFound && strings.HasPrefix(rec.Header().Get("Location"), "https://www.example.com/callback?code=")
}

// serveAuthorize drives the authorize flow. One login provider redirects to
// its login page, several render the selection page that names them.
func serveAuthorize(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", reloadTestAuthorizeURL, nil))
	return rec
}

func assertSingleProviderGeneration(t *testing.T, h http.Handler) {
	t.Helper()
	rec := serveAuthorize(t, h)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Fatalf("expected redirect to the single provider login page, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestConfigReloaderAppliesOAuthConfigChange(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	assertSingleProviderGeneration(t, serverConfig.oauthHandler)

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the selection page after reload, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "second") {
		t.Fatal("selection page after reload does not name the new provider")
	}
}

// TestConfigReloaderAppliesProxyCAAddition verifies that a reload which
// introduces a proxy CA is applied and swaps in the new generation instead
// of crashing the reload path on the hook map.
func TestConfigReloaderAppliesProxyCAAddition(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	assertSingleProviderGeneration(t, serverConfig.oauthHandler)

	proxyCAFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
	proxyCAPEM, _, _ := generateCA(t)
	writeFile(t, proxyCAFile, proxyCAPEM)
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	updated.OAuthConfig.ProxyTrustedCA = proxyCAFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected the selection page after reload, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(rec.Body.String(), "second") {
		t.Fatal("selection page after reload does not name the new provider")
	}
}

// TestConfigReloaderUpdatesAdvertisedClientCA verifies that an accepted
// reload swaps the CA bundle advertised in the TLS handshake.
func TestConfigReloaderUpdatesAdvertisedClientCA(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	proxyCAPEM, _, _ := generateCA(t)
	caFile := filepath.Join(t.TempDir(), "idp-client-ca.pem")
	writeFile(t, caFile, proxyCAPEM)
	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = caFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	content := string(serverConfig.idpClientCA.CurrentCABundleContent())
	if !strings.Contains(content, "BEGIN CERTIFICATE") {
		t.Fatalf("an accepted reload must update the advertised client CA bundle, got %q", content)
	}
}

// TestConfigReloaderRejectsBundleWithMalformedBlock verifies that a
// client CA bundle with a malformed certificate block is rejected at
// construction: the TLS controller parses the advertised bundle strictly
// and would refuse to serve it, so accepting it would leave the handler on
// the new generation while TLS keeps advertising the old CAs.
func TestConfigReloaderRejectsBundleWithMalformedBlock(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	proxyCAPEM, _, _ := generateCA(t)
	// one valid certificate plus a block that decodes to invalid DER:
	// AppendCertsFromPEM tolerates it, the TLS controller parser does not
	bundle := string(proxyCAPEM) + "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
	caFile := filepath.Join(t.TempDir(), "idp-client-ca.pem")
	writeFile(t, caFile, []byte(bundle))
	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = caFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	if content := serverConfig.idpClientCA.CurrentCABundleContent(); len(content) != 0 {
		t.Fatalf("a candidate with a malformed CA block must leave the advertised bundle untouched, got %q", content)
	}
	assertSingleProviderGeneration(t, serverConfig.oauthHandler)
}

// TestConfigReloaderRejectedCandidateLeavesAdvertisedClientCA verifies that
// a candidate rejected after construction leaves the advertised CA bundle
// untouched.
func TestConfigReloaderRejectedCandidateLeavesAdvertisedClientCA(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	proxyCAPEM, _, _ := generateCA(t)
	caFile := filepath.Join(t.TempDir(), "idp-client-ca.pem")
	writeFile(t, caFile, proxyCAPEM)
	// the first IdP client CA is collected, then the second fails
	// construction on a missing CA file
	updated := newReloadTestConfig(requestHeaderProvider("first"), requestHeaderProvider("second"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = caFile
	updated.OAuthConfig.IdentityProviders[1].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = "/nonexistent/ca.pem"
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	if content := serverConfig.idpClientCA.CurrentCABundleContent(); len(content) != 0 {
		t.Fatalf("a rejected candidate must leave the advertised CA bundle untouched, got %q", string(content))
	}
}

// TestWithOAuthRejectsConflictingProviderRoutes verifies that provider
// names whose normalized routes collide or escape the route prefix fail
// construction with an error instead of panicking the mux.
func TestWithOAuthRejectsConflictingProviderRoutes(t *testing.T) {
	tests := []struct {
		name      string
		providers []osinv1.IdentityProvider
	}{
		{"names normalizing to the same route", []osinv1.IdentityProvider{denyAllProvider("a"), denyAllProvider("a/")}},
		{"name escaping the login prefix", []osinv1.IdentityProvider{denyAllProvider("first"), denyAllProvider("..")}},
		{"duplicate provider names", []osinv1.IdentityProvider{denyAllProvider("a"), denyAllProvider("a")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConfig := newReloadTestServerConfig(t, newReloadTestConfig(tt.providers...))
			if _, err := serverConfig.WithOAuth(http.NotFoundHandler()); err == nil {
				t.Fatal("expected an error for conflicting provider routes")
			}
		})
	}
}

// TestConfigReloaderRejectsConflictingProviderRoutes verifies that a
// candidate whose provider routes collide is rejected and the previous
// generation keeps serving.
func TestConfigReloaderRejectsConflictingProviderRoutes(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	colliding := newReloadTestConfig(denyAllProvider("a"), denyAllProvider("a/"))
	writeReloadTestConfig(t, reloader.configPath, colliding)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	assertSingleProviderGeneration(t, serverConfig.oauthHandler)

	duplicate := newReloadTestConfig(denyAllProvider("b"), denyAllProvider("b"))
	writeReloadTestConfig(t, reloader.configPath, duplicate)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	assertSingleProviderGeneration(t, serverConfig.oauthHandler)
}

// TestConfigReloaderKeepsSessionsAcrossUnrelatedChange verifies that a
// reload which does not touch the session secrets file keeps existing
// sessions: the cookie the pre-reload generation issued must still
// authenticate through the reloaded generation.
func TestConfigReloaderKeepsSessionsAcrossUnrelatedChange(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))
	htpasswdFile := filepath.Join(t.TempDir(), "users.htpasswd")
	writeFile(t, htpasswdFile, []byte("user1:$apr1$6TMtuxUJ$0M76TkGjp0qVg/e7rfk22.\n"))

	initial := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile))
	initial.OAuthConfig.SessionConfig.SessionName = "ssn"
	initial.OAuthConfig.SessionConfig.SessionMaxAgeSeconds = 3600
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	serverConfig := newReloadTestServerWithFileSessions(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	cookie := loginForSessionCookie(t, serverConfig.oauthHandler)

	updated := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile), denyAllProvider("second"))
	updated.OAuthConfig.SessionConfig = initial.OAuthConfig.SessionConfig
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	if !authorizeWithSessionCookie(t, serverConfig.oauthHandler, cookie) {
		t.Fatal("a cookie issued before an unrelated reload must still authenticate through the reloaded generation")
	}
}

// TestConfigReloaderAppliesSessionSecretsRotation verifies that a
// rotation of the session secrets file reaches the store the reloaded
// generation serves: an old-key cookie decodes through the fallback pair,
// a newly issued cookie uses the new primary key, and dropping the
// fallback ends the old key.
func TestConfigReloaderAppliesSessionSecretsRotation(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	oldAuth, oldEnc := strings.Repeat("a", 32), strings.Repeat("b", 32)
	newAuth, newEnc := strings.Repeat("c", 32), strings.Repeat("d", 32)
	writeSessionSecretsFile(t, secretsFile, oldAuth, oldEnc)
	htpasswdFile := filepath.Join(t.TempDir(), "users.htpasswd")
	writeFile(t, htpasswdFile, []byte("user1:$apr1$6TMtuxUJ$0M76TkGjp0qVg/e7rfk22.\n"))

	initial := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile))
	initial.OAuthConfig.SessionConfig.SessionName = "ssn"
	initial.OAuthConfig.SessionConfig.SessionMaxAgeSeconds = 3600
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	serverConfig := newReloadTestServerWithFileSessions(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	// the authorize flow invalidates a cookie it consumes, so the negative
	// check later keeps an unconsumed old-key cookie
	consumedCookie := loginForSessionCookie(t, serverConfig.oauthHandler)
	keptCookie := loginForSessionCookie(t, serverConfig.oauthHandler)

	// the rotation moves the new key first and keeps the old one as a
	// fallback, the shape that lets existing sessions survive
	writeSessionSecretsPairs(t, secretsFile, [2]string{newAuth, newEnc}, [2]string{oldAuth, oldEnc})
	// the second provider is not password-based, so the login form keeps
	// its single-provider route and the reloaded generation can issue a
	// fresh cookie
	updated := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile), requestHeaderProvider("rh"))
	updated.OAuthConfig.SessionConfig = initial.OAuthConfig.SessionConfig
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	if !authorizeWithSessionCookie(t, serverConfig.oauthHandler, consumedCookie) {
		t.Fatal("an old-key cookie must still authenticate through the fallback pair of the reloaded generation")
	}

	newCookie := loginForSessionCookie(t, serverConfig.oauthHandler)

	// dropping the fallback leaves the new primary alone: a newly issued
	// cookie survives it, an old-key cookie does not
	writeSessionSecretsFile(t, secretsFile, newAuth, newEnc)
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	if !authorizeWithSessionCookie(t, serverConfig.oauthHandler, newCookie) {
		t.Fatal("a cookie issued by the rotated generation must authenticate through the new primary key")
	}
	if authorizeWithSessionCookie(t, serverConfig.oauthHandler, keptCookie) {
		t.Fatal("an old-key cookie must stop authenticating once the fallback is dropped")
	}
}

// TestConfigReloaderAppliesSessionSecretsRotationWithEqualConfig verifies
// that rotating the session secrets file applies even when oauthConfig is
// byte-identical, and the rotation reaches the store the reloaded
// generation serves: the skip decision compares the resolved key material,
// not only the configuration section, and an old-key cookie still
// authenticates through the fallback pair.
func TestConfigReloaderAppliesSessionSecretsRotationWithEqualConfig(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))
	htpasswdFile := filepath.Join(t.TempDir(), "users.htpasswd")
	writeFile(t, htpasswdFile, []byte("user1:$apr1$6TMtuxUJ$0M76TkGjp0qVg/e7rfk22.\n"))

	initial := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile))
	initial.OAuthConfig.SessionConfig.SessionName = "ssn"
	initial.OAuthConfig.SessionConfig.SessionMaxAgeSeconds = 3600
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	serverConfig := newReloadTestServerWithFileSessions(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	cookie := loginForSessionCookie(t, serverConfig.oauthHandler)

	writeSessionSecretsPairs(t, secretsFile,
		[2]string{strings.Repeat("c", 32), strings.Repeat("d", 32)},
		[2]string{strings.Repeat("a", 32), strings.Repeat("b", 32)})
	// oauthConfig stays byte-identical, only the file content rotated
	writeReloadTestConfig(t, reloader.configPath, initial)
	skippedBefore := reloadCounterValue(t, metrics.ConfigReloadSkipped)
	reloadCounterDelta(t, metrics.ConfigReloadApplied, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})
	if got := reloadCounterValue(t, metrics.ConfigReloadSkipped); got != skippedBefore {
		t.Fatalf("a rotated secrets file behind an equal oauthConfig must not be skipped, got %d skipped outcomes", got-skippedBefore)
	}
	if !authorizeWithSessionCookie(t, serverConfig.oauthHandler, cookie) {
		t.Fatal("an old-key cookie must still authenticate through the fallback pair of the generation the equal-config rotation applied")
	}
}

// blockingBootstrapUser blocks its IsEnabled call until unblocked, the
// stall the vendored context.TODO request can produce.
type blockingBootstrapUser struct {
	unblock chan struct{}
}

var _ bootstrap.BootstrapUserDataGetter = blockingBootstrapUser{}

func (b blockingBootstrapUser) IsEnabled() (bool, error) {
	<-b.unblock
	return false, nil
}

func (blockingBootstrapUser) Get() (*bootstrap.BootstrapUserData, bool, error) {
	return nil, false, nil
}

// TestBootstrapUserEnabledBoundsStalledCheck verifies that a stalled
// bootstrap user check cannot block a candidate forever: the bounded
// wrapper rejects the candidate after the timeout, so the watcher
// goroutine keeps processing configuration changes.
func TestBootstrapUserEnabledBoundsStalledCheck(t *testing.T) {
	bootstrapCheckTimeout = 50 * time.Millisecond
	t.Cleanup(func() { bootstrapCheckTimeout = 10 * time.Second })

	blocked := blockingBootstrapUser{unblock: make(chan struct{})}
	t.Cleanup(func() { close(blocked.unblock) })

	type outcome struct {
		enabled bool
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		enabled, err := bootstrapUserEnabled(blocked)
		done <- outcome{enabled, err}
	}()

	select {
	case got := <-done:
		if got.err == nil {
			t.Fatal("a stalled bootstrap user check must reject the candidate")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled bootstrap user check must not block the candidate forever")
	}
}

// htpasswdProvider builds a password login provider backed by an htpasswd
// file, whose absence makes candidate construction fail transiently.
func htpasswdProvider(name, file string) osinv1.IdentityProvider {
	return osinv1.IdentityProvider{
		Name:          name,
		UseAsLogin:    true,
		MappingMethod: string(identitymapper.MappingMethodClaim),
		Provider: runtime.RawExtension{
			Object: &osinv1.HTPasswdPasswordIdentityProvider{
				TypeMeta: metav1.TypeMeta{
					APIVersion: osinv1.GroupVersion.String(),
					Kind:       "HTPasswdPasswordIdentityProvider",
				},
				File: file,
			},
		},
	}
}

// oidcChallengerProvider builds an OAuth identity provider, which
// claims a callback route and serves it without needing a login session.
func oidcChallengerProvider(name string) osinv1.IdentityProvider {
	return osinv1.IdentityProvider{
		Name:            name,
		UseAsChallenger: true,
		MappingMethod:   string(identitymapper.MappingMethodClaim),
		Provider: runtime.RawExtension{
			Object: &osinv1.OpenIDIdentityProvider{
				ClientID: "client-id",
				ClientSecret: configv1.StringSource{StringSourceSpec: configv1.StringSourceSpec{
					Value: "client-secret",
				}},
				URLs: osinv1.OpenIDURLs{
					Authorize: "https://provider.com/authorize",
					Token:     "https://provider.com/token",
				},
				Claims: osinv1.OpenIDClaims{
					ID: []string{"id-claim"},
				},
			},
		},
	}
}

// TestWithOAuthAppliesDistinctRoutesToEncodingAliases verifies that two
// provider names which decode to the same http.ServeMux segment both
// construct and serve: the canonical segment encoding escapes % itself, so
// ServeMux, which compares decoded segments, registers two distinct
// patterns instead of panicking the second registration.
func TestWithOAuthAppliesDistinctRoutesToEncodingAliases(t *testing.T) {
	serverConfig := newReloadTestServerConfig(t, newReloadTestConfig(oidcChallengerProvider("abc"), oidcChallengerProvider("a%62c")))
	mux, err := serverConfig.WithOAuth(http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"abc", "a%62c"} {
		callbackPath := openShiftOAuthCallbackPrefix + "/" + urlSegment(name)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, callbackPath, nil))
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("provider %q: expected its callback handler at %s, got %d", name, callbackPath, rec.Code)
		}
	}
}

// TestSessionSecretsNilConfigResolvesProcessSecrets verifies that a nil
// session config resolves the process-lifetime secrets instead of
// dereferencing the absent config: sessions disabled is a starting state,
// not a panic.
func TestSessionSecretsNilConfigResolvesProcessSecrets(t *testing.T) {
	deps := &OAuthProcessDependencies{SessionSecrets: newSessionSecrets()}

	secrets, err := sessionSecretsFor(deps, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(secrets, deps.SessionSecrets) {
		t.Fatal("a nil session config must resolve the process-lifetime secrets")
	}
}

// TestConfigReloaderWorksWithoutSessionConfig verifies that a configuration
// without SessionConfig starts the reloader and reloads: the absent config
// counts as no key rotation on every path, not as a nil dereference that
// kills the reload goroutine. The observable is the preserved header list
// of the swapped generation.
func TestConfigReloaderWorksWithoutSessionConfig(t *testing.T) {
	initial := reloadTestConfigWithoutSessions(requestHeaderProvider("rh", "X-Remote-User"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := reloadTestConfigWithoutSessions(requestHeaderProvider("rh", "X-Other-User"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	// an equal reload exercises the skip path, which resolves the session
	// material of the nil config before comparing
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	deleter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Other-User")
		serverConfig.oauthHandler.WithRestore(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := r.Header["X-Other-User"]; ok {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}),
		).ServeHTTP(w, r)
	})
	handler := serverConfig.oauthHandler.WithPreserve(deleter)
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Other-User", "remote-user")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatal("a reload without a session config must swap the generation")
	}
}

// reloadTestConfigWithoutSessions builds a reload test config whose
// session config is nil, the starting state where sessions are disabled.
func reloadTestConfigWithoutSessions(providers ...osinv1.IdentityProvider) *osinv1.OsinServerConfig {
	config := newReloadTestConfig(providers...)
	config.OAuthConfig.SessionConfig = nil
	return config
}

// TestSessionSecretsStableWithoutFile verifies that the process-lifetime
// secrets are returned for every candidate when no file is configured, so
// an unrelated SessionConfig change never rotates the keys.
func TestSessionSecretsStableWithoutFile(t *testing.T) {
	deps := &OAuthProcessDependencies{SessionSecrets: newSessionSecrets()}

	first, err := sessionSecretsFor(deps, &osinv1.SessionConfig{})
	if err != nil {
		t.Fatal(err)
	}
	changed, err := sessionSecretsFor(deps, &osinv1.SessionConfig{SessionMaxAgeSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, deps.SessionSecrets) || !reflect.DeepEqual(changed, deps.SessionSecrets) {
		t.Fatal("without a secrets file every candidate must resolve the process-lifetime secrets")
	}
}

func writeSessionSecretsFile(t *testing.T, path, auth, enc string) {
	writeSessionSecretsPairs(t, path, [2]string{auth, enc})
}

// writeSessionSecretsPairs writes the file with several key pairs: the
// first is the primary the store encodes with, the rest only decode, the
// fallback shape a rotation takes when existing sessions must survive.
func writeSessionSecretsPairs(t *testing.T, path string, pairs ...[2]string) {
	t.Helper()
	secrets := &osinv1.SessionSecrets{}
	for _, pair := range pairs {
		secrets.Secrets = append(secrets.Secrets, osinv1.SessionSecret{Authentication: pair[0], Encryption: pair[1]})
	}
	data, err := helpers.WriteYAML(secrets, osinv1.Install)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConfigReloaderRefusesChangeOutsideOAuthConfig(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	// the file changes both a static field and the provider list: the static
	// change must refuse the whole configuration
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	updated.CORSAllowedOrigins = []string{"https://example.com"}
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	assertSingleProviderGeneration(t, serverConfig.oauthHandler)
}

func TestConfigReloaderSkipsEqualConfig(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	// a sentinel handler proves the absence of a swap: an equal
	// configuration must leave it serving
	sentinel := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	serverConfig.oauthHandler.publish(&generation{
		handler:          sentinel,
		preservedHeaders: headers.List(&initial.OAuthConfig),
	})

	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("equal configuration must not swap the handler, got %d", rec.Code)
	}
}

func TestConfigReloaderRejectsInvalidOAuthConfig(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	// an unknown grant method fails handler construction
	invalid := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	invalid.OAuthConfig.GrantConfig.Method = "invalid"
	writeReloadTestConfig(t, reloader.configPath, invalid)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	assertSingleProviderGeneration(t, serverConfig.oauthHandler)
}

func TestConfigReloaderDigest(t *testing.T) {
	first := newReloadTestConfig(denyAllProvider("first")).OAuthConfig
	firstAgain := newReloadTestConfig(denyAllProvider("first")).OAuthConfig
	second := newReloadTestConfig(denyAllProvider("second")).OAuthConfig

	if oauthConfigDigest(first) != oauthConfigDigest(firstAgain) {
		t.Fatal("equal configurations must produce the same digest")
	}
	if oauthConfigDigest(first) == oauthConfigDigest(second) {
		t.Fatal("different configurations must produce different digests")
	}
}

// reloadCounterDelta asserts that call produces exactly one outcome.
func reloadCounterDelta(t *testing.T, outcome string, call func()) {
	t.Helper()
	before := reloadCounterValue(t, outcome)
	call()
	after := reloadCounterValue(t, outcome)
	if after != before+1 {
		t.Fatalf("expected one %s outcome, got %d", outcome, after-before)
	}
}

func reloadCounterValue(t *testing.T, outcome string) int {
	t.Helper()
	families, err := legacyregistry.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, family := range families {
		if family.GetName() != "openshift_auth_config_reload_count" {
			continue
		}
		for _, metric := range family.GetMetric() {
			for _, label := range metric.GetLabel() {
				if label.GetName() == "outcome" && label.GetValue() == outcome {
					total += int(metric.GetCounter().GetValue())
				}
			}
		}
	}
	return total
}

func reloadTestEvents(t *testing.T, serverConfig *OAuthServerConfig) []corev1.Event {
	t.Helper()
	fake := serverConfig.ExtraOAuthConfig.Process.KubeClient.(*fakekube.Clientset)
	events, err := fake.CoreV1().Events("test").List(context.TODO(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return events.Items
}

func TestConfigReloaderRecordsAppliedOutcome(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	reloader.eventNamespace = "test"

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	reloadCounterDelta(t, metrics.ConfigReloadApplied, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})

	events := reloadTestEvents(t, serverConfig)
	if len(events) != 1 {
		t.Fatalf("expected one reload event, got %d", len(events))
	}
	event := events[0]
	if event.Reason != "OAuthConfigReloaded" || event.Type != "Normal" {
		t.Fatalf("unexpected reload event %s %s", event.Type, event.Reason)
	}
	if !strings.Contains(event.Message, oauthConfigDigest(reloader.current)) {
		t.Fatal("reload event message does not carry the new configuration digest")
	}
}

func TestConfigReloaderRecordsRefusedOutcome(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	reloader.eventNamespace = "test"

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	updated.CORSAllowedOrigins = []string{"https://example.com"}
	writeReloadTestConfig(t, reloader.configPath, updated)
	reloadCounterDelta(t, metrics.ConfigReloadRefused, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})

	events := reloadTestEvents(t, serverConfig)
	if len(events) != 1 {
		t.Fatalf("expected one refusal event, got %d", len(events))
	}
	event := events[0]
	if event.Reason != "OAuthConfigStaticChangeRefused" || event.Type != "Warning" {
		t.Fatalf("unexpected refusal event %s %s", event.Type, event.Reason)
	}
	if !strings.Contains(event.Message, oauthConfigDigest(reloader.current)) {
		t.Fatal("refusal event message does not carry the serving configuration digest")
	}
}

func requestHeaderProvider(name string, requestHeaders ...string) osinv1.IdentityProvider {
	return osinv1.IdentityProvider{
		Name:            name,
		UseAsChallenger: true,
		MappingMethod:   string(identitymapper.MappingMethodClaim),
		Provider: runtime.RawExtension{
			Object: &osinv1.RequestHeaderIdentityProvider{
				TypeMeta: metav1.TypeMeta{
					APIVersion: osinv1.GroupVersion.String(),
					Kind:       "RequestHeaderIdentityProvider",
				},
				Headers: requestHeaders,
			},
		},
	}
}

func TestConfigReloaderUpdatesPreservedHeaders(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(denyAllProvider("first"), requestHeaderProvider("rh", "X-Remote-User"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	// the observable is the middleware roundtrip on the current generation:
	// the header of the reloaded request-header IdP must survive the chain,
	// where the deleter stands in for the kube chain that strips it
	deleter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Remote-User")
		serverConfig.oauthHandler.WithRestore(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := r.Header["X-Remote-User"]; ok {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}),
		).ServeHTTP(w, r)
	})
	handler := serverConfig.oauthHandler.WithPreserve(deleter)
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Remote-User", "remote-user")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatal("a reloaded request-header IdP header must survive the chain")
	}
}

// newHandshakeTLSHarness builds the secure-serving TLS wiring around an
// idpClientCABundle: a real DynamicServingCertificateController over a
// base TLS config whose GetConfigForClient serves the dynamic content,
// the same chain secure_serving.go installs. With run false the
// controller never processes its queue: convergence is unreachable, the
// state of a stalled TLS controller.
func newHandshakeTLSHarness(t *testing.T, run bool) (bundle *idpClientCABundle, baseTLS *tls.Config, clientRoots *x509.CertPool) {
	t.Helper()
	_, serverCACert, serverCAKey := generateCA(t)
	serverCert := generateServerCert(t, serverCACert, serverCAKey)
	clientRoots = x509.NewCertPool()
	clientRoots.AddCert(serverCACert)

	bundle = newIDPClientCABundle(nil)
	baseTLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}
	controller := dynamiccertificates.NewDynamicServingCertificateController(baseTLS, bundle, nil, nil, nil)
	baseTLS.GetConfigForClient = controller.GetConfigForClient
	bundle.AddListener(controller)
	if run {
		stop := make(chan struct{})
		t.Cleanup(func() { close(stop) })
		go controller.Run(1, stop)
	}
	return bundle, baseTLS, clientRoots
}

// gatedCABundle delays the controller's content read until released, so
// the controller keeps serving the previous bundle while a reload waits
// for convergence: the hold is deterministic, no sleep races the enqueue.
type gatedCABundle struct {
	dynamiccertificates.CAContentProvider
	mu    sync.Mutex
	held  bool
	block chan struct{}
}

func (g *gatedCABundle) hold() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = true
}

func (g *gatedCABundle) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.held = false
	if g.block != nil {
		close(g.block)
		g.block = nil
	}
}

func (g *gatedCABundle) CurrentCABundleContent() []byte {
	g.mu.Lock()
	if g.held && g.block == nil {
		g.block = make(chan struct{})
	}
	block := g.block
	g.mu.Unlock()
	if block != nil {
		<-block
	}
	return g.CAContentProvider.CurrentCABundleContent()
}

// newGatedHandshakeTLSHarness builds the handshake harness whose
// controller reads its CA content through a gate the test controls: the
// controller runs and serves, and a held gate freezes it on the bundle it
// already serves.
func newGatedHandshakeTLSHarness(t *testing.T) (bundle *idpClientCABundle, gate *gatedCABundle, baseTLS *tls.Config, clientRoots *x509.CertPool) {
	t.Helper()
	_, serverCACert, serverCAKey := generateCA(t)
	serverCert := generateServerCert(t, serverCACert, serverCAKey)
	clientRoots = x509.NewCertPool()
	clientRoots.AddCert(serverCACert)

	bundle = newIDPClientCABundle(nil)
	gate = &gatedCABundle{CAContentProvider: bundle}
	baseTLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}
	controller := dynamiccertificates.NewDynamicServingCertificateController(baseTLS, gate, nil, nil, nil)
	baseTLS.GetConfigForClient = controller.GetConfigForClient
	bundle.AddListener(controller)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go controller.Run(1, stop)
	return bundle, gate, baseTLS, clientRoots
}

// probeResult carries the server-side outcome of the probe round trip.
type probeResult struct {
	n   int
	err error
}

// stopAndJoinProbe closes the listener before joining the probe goroutine:
// the deferred close runs after the join, and a goroutine still blocked in
// Accept would hang the failure path until the package timeout. The
// reference error is returned unchanged, so the probe outcome names the
// actual cause.
func stopAndJoinProbe(t *testing.T, err error, ln net.Listener, probe <-chan probeResult) error {
	t.Helper()
	if closeErr := ln.Close(); closeErr != nil {
		t.Logf("closing the probe listener failed: %v", closeErr)
	}
	<-probe
	return err
}

// handshakeAcceptableCASubjects performs a handshake without a client
// certificate and returns the CA subjects the server advertised in its
// certificate request. The advertised names are the production signal:
// they follow the served bundle regardless of the ClientAuth mode, which
// production sets to RequestClientCert.
func handshakeAcceptableCASubjects(t *testing.T, baseTLS *tls.Config, clientRoots *x509.CertPool) [][]byte {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", baseTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ln.Close(); err != nil {
			t.Logf("closing the TLS probe listener failed: %v", err)
		}
	}()
	probe := make(chan probeResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			probe <- probeResult{err: err}
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				t.Logf("closing the TLS probe connection failed: %v", err)
			}
		}()
		// a stalled read must end within the deadline the test owns, the
		// join in the failure paths cannot wait longer
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			probe <- probeResult{err: err}
			return
		}
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		probe <- probeResult{n: n, err: err}
	}()
	var acceptable [][]byte
	clientTLS := &tls.Config{
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			acceptable = info.AcceptableCAs
			// an empty certificate sends none, a nil return is invalid
			return &tls.Certificate{}, nil
		},
		RootCAs:    clientRoots,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}
	// the same bounds as clientHandshake: a stalled dial, handshake or probe
	// ends within the deadline the test owns
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rawConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("the probe dial failed: %v", err)
	}
	client := tls.Client(rawConn, clientTLS)
	defer func() {
		if err := client.Close(); err != nil {
			t.Logf("closing the TLS probe client failed: %v", err)
		}
	}()
	if err := client.HandshakeContext(dialCtx); err != nil {
		t.Fatalf("the handshake must succeed without a client certificate: %v", err)
	}
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("setting the probe deadline failed: %v", err)
	}
	if _, err := client.Write([]byte("probe")); err != nil {
		t.Fatalf("the probe round trip failed: %v", err)
	}
	if _, err := io.Copy(io.Discard, client); err != nil {
		t.Fatalf("the probe round trip failed: %v", err)
	}
	result := <-probe
	if result.err != nil || result.n == 0 {
		t.Fatalf("the server side of the probe round trip failed: %d %v", result.n, result.err)
	}
	return acceptable
}

// clientHandshake performs a real TLS handshake against the harness
// config, presenting the given client certificate. It returns the client
// side error, so a rejected credential reads as a failed handshake. The
// success path also requires the server side to have received the probe:
// a clean EOF alone does not prove the round trip.
func clientHandshake(t *testing.T, baseTLS *tls.Config, clientCert tls.Certificate, rootCAs *x509.CertPool) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", baseTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ln.Close(); err != nil {
			t.Logf("closing the TLS probe listener failed: %v", err)
		}
	}()
	probe := make(chan probeResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			probe <- probeResult{err: err}
			return
		}
		defer func() {
			if err := conn.Close(); err != nil {
				// on a rejected credential the peer drops first: the failed
				// close is the normal failure path here
				t.Logf("closing the TLS probe connection failed: %v", err)
			}
		}()
		// a stalled read must end within the deadline the test owns, the
		// joins in the failure paths below cannot wait longer
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			probe <- probeResult{err: err}
			return
		}
		// read the probe round trip, then close: the client sees EOF on
		// success and a broken connection when its certificate was rejected
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		probe <- probeResult{n: n, err: err}
	}()
	// stopAndJoinProbe closes the listener before joining the probe
	// goroutine: the deferred close runs after the join, and a goroutine
	// still blocked in Accept would hang the failure path until the package
	// timeout
	clientTLS := &tls.Config{
		// send the certificate regardless of the server's acceptable CA
		// list, as curl and openssl do: whether the handshake then survives
		// verification is the signal of which CA list the server serves
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &clientCert, nil
		},
		RootCAs:    rootCAs,
		ServerName: "localhost",
		MinVersion: tls.VersionTLS12,
	}
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rawConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", ln.Addr().String())
	if err != nil {
		return stopAndJoinProbe(t, err, ln, probe)
	}
	client := tls.Client(rawConn, clientTLS)
	defer func() {
		if err := client.Close(); err != nil {
			// on a rejected credential the server drops first: the failed
			// close is the normal failure path here
			t.Logf("closing the TLS probe client failed: %v", err)
		}
	}()
	if err := client.HandshakeContext(dialCtx); err != nil {
		return stopAndJoinProbe(t, err, ln, probe)
	}
	// the same bound covers the probe round trip, so a stalled read or
	// write ends within the deadline the test owns
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return stopAndJoinProbe(t, err, ln, probe)
	}
	// in TLS 1.3 the client finishes its handshake before the server
	// decides on the presented certificate: only a round trip proves the
	// connection was accepted
	if _, err := client.Write([]byte("probe")); err != nil {
		return stopAndJoinProbe(t, err, ln, probe)
	}
	if _, err := io.Copy(io.Discard, client); err != nil {
		return stopAndJoinProbe(t, err, ln, probe)
	}
	result := <-probe
	if result.err != nil {
		return fmt.Errorf("the server side of the probe round trip failed: %w", result.err)
	}
	if result.n == 0 {
		return fmt.Errorf("the server side of the probe round trip received no data")
	}
	return nil
}

// TestIDPClientCABundleHandshakeConvergence verifies that the convergence
// wait reports true exactly when the TLS controller serves the bundle
// content it is asked about.
func TestIDPClientCABundleHandshakeConvergence(t *testing.T) {
	tlsConvergenceTimeout = 250 * time.Millisecond
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	bundle, _, _ := newHandshakeTLSHarness(t, true)

	servedCAPEM, _, _ := generateCAWithCN(t, "served-ca")
	bundle.set(servedCAPEM)
	if !bundle.waitForHandshakeConvergence(servedCAPEM) {
		t.Fatal("the wait must report convergence once the controller serves the installed bundle")
	}

	unservedCAPEM, _, _ := generateCAWithCN(t, "unserved-ca")
	if bundle.waitForHandshakeConvergence(unservedCAPEM) {
		t.Fatal("the wait must not report convergence for a bundle the controller does not serve")
	}
}

// TestIDPClientCABundleHandshakeConvergenceWithInnerCA verifies that the
// convergence wait compares the full served pool, not only the IdP
// subjects: when secure serving already has a distinct client CA, the
// controller serves that CA beside the IdP CA, and the wait must still
// recognize the converged state.
func TestIDPClientCABundleHandshakeConvergenceWithInnerCA(t *testing.T) {
	tlsConvergenceTimeout = 500 * time.Millisecond
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	innerCAPEM, _, _ := generateCAWithCN(t, "inner-client-ca")
	inner, err := dynamiccertificates.NewStaticCAContent("inner", innerCAPEM)
	if err != nil {
		t.Fatal(err)
	}
	bundle := newIDPClientCABundle(inner)
	baseTLS := &tls.Config{
		ClientAuth: tls.VerifyClientCertIfGiven,
		MinVersion: tls.VersionTLS12,
	}
	controller := dynamiccertificates.NewDynamicServingCertificateController(baseTLS, bundle, nil, nil, nil)
	baseTLS.GetConfigForClient = controller.GetConfigForClient
	bundle.AddListener(controller)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go controller.Run(1, stop)

	idpCAPEM, _, _ := generateCAWithCN(t, "idp-client-ca")
	bundle.set(idpCAPEM)
	if !bundle.waitForHandshakeConvergence(idpCAPEM) {
		t.Fatal("the wait must report convergence once the controller serves the inner CA beside the IdP CA")
	}
}

// TestIDPClientCABundleHandshakeConvergenceComparesCertIdentities
// verifies that the convergence wait compares certificate identities, not
// subject names: a replacement that keeps the subject but changes the key
// must not pass before the controller serves it.
func TestIDPClientCABundleHandshakeConvergenceComparesCertIdentities(t *testing.T) {
	tlsConvergenceTimeout = 250 * time.Millisecond
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	bundle, _, _ := newHandshakeTLSHarness(t, true)

	servedCAPEM, _, _ := generateCAWithCN(t, "same-subject-ca")
	bundle.set(servedCAPEM)
	if !bundle.waitForHandshakeConvergence(servedCAPEM) {
		t.Fatal("the wait must report convergence once the controller serves the installed bundle")
	}

	// same subject, new key: the served pool still holds the old
	// certificate, so the identities differ even though the subjects match
	replacedCAPEM, _, _ := generateCAWithCN(t, "same-subject-ca")
	if bundle.waitForHandshakeConvergence(replacedCAPEM) {
		t.Fatal("the wait must not report convergence for a replacement that keeps the subject but changes the key")
	}
}

// TestConfigReloaderWaitsForHandshakeCAConvergence verifies that the
// publish point waits for the TLS controller before publishing the
// handler: while convergence is pending a request still meets the old
// handler and the handshake still advertises the old CA list, and the
// reload completes only once the controller converges.
func TestConfigReloaderWaitsForHandshakeCAConvergence(t *testing.T) {
	tlsConvergenceTimeout = 10 * time.Second
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	bundle, gate, baseTLS, clientRoots := newGatedHandshakeTLSHarness(t)

	newCAPEM, newCACert, _ := generateCA(t)
	newCAFile := filepath.Join(t.TempDir(), "idp-client-ca-new.pem")
	writeFile(t, newCAFile, newCAPEM)

	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	serverConfig.idpClientCA = bundle
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = newCAFile
	writeReloadTestConfig(t, reloader.configPath, updated)

	// hold the controller: the reload reaches the convergence wait and
	// stays there, the state of a TLS controller that has not converged
	gate.hold()
	// a failed assertion below must leave no controller blocked on the
	// held gate: the cleanup releases it in every outcome
	t.Cleanup(gate.release)
	reloadDone := make(chan error, 1)
	go func() { reloadDone <- reloader.reload() }()

	// the swap point installs the new bundle content right before the
	// wait: once it is visible the reload is waiting, held by the gate
	deadline := time.Now().Add(10 * time.Second)
	for len(bundle.CurrentCABundleContent()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the reload never installed the new bundle content")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// a request while convergence is pending must meet the old handler
	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Fatalf("while convergence is pending the old handler must serve, got %d %s", rec.Code, rec.Header().Get("Location"))
	}
	// the handshake still advertises the old CA list: the controller has
	// not converged on the new bundle
	for _, subject := range handshakeAcceptableCASubjects(t, baseTLS, clientRoots) {
		if bytes.Equal(subject, newCACert.RawSubject) {
			t.Fatal("while convergence is pending the handshake must not advertise the new IdP client CA")
		}
	}
	select {
	case err := <-reloadDone:
		t.Fatalf("the reload must not complete while convergence is pending, got %v", err)
	default:
	}

	// release: the controller converges on the new bundle, the reload
	// completes and publishes
	gate.release()
	select {
	case err := <-reloadDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the reload never completed after the controller converged")
	}

	rec = serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Fatal("after convergence the new handler must serve, not the login redirect of the old one")
	}
	advertised := false
	for _, subject := range handshakeAcceptableCASubjects(t, baseTLS, clientRoots) {
		if bytes.Equal(subject, newCACert.RawSubject) {
			advertised = true
		}
	}
	if !advertised {
		t.Fatal("after convergence the handshake must advertise the new IdP client CA")
	}
}

// TestConfigReloaderPublishesAfterHandshakeCAConvergence verifies that a
// reload which changes the advertised client CA bundle publishes the new
// handler generation only once the TLS handshake serves the new bundle:
// a client presenting the new IdP CA meets the new handler, and the
// replaced CA no longer passes the handshake.
func TestConfigReloaderPublishesAfterHandshakeCAConvergence(t *testing.T) {
	tlsConvergenceTimeout = 500 * time.Millisecond
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	bundle, baseTLS, clientRoots := newHandshakeTLSHarness(t, true)

	oldCAPEM, oldCACert, oldCAKey := generateCAWithCN(t, "old-idp-ca")
	oldCAFile := filepath.Join(t.TempDir(), "idp-client-ca-old.pem")
	writeFile(t, oldCAFile, oldCAPEM)
	newCAPEM, newCACert, newCAKey := generateCAWithCN(t, "new-idp-ca")
	newCAFile := filepath.Join(t.TempDir(), "idp-client-ca-new.pem")
	writeFile(t, newCAFile, newCAPEM)

	initial := newReloadTestConfig(requestHeaderProvider("rh"))
	initial.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = oldCAFile
	serverConfig := newReloadTestServer(t, initial)
	serverConfig.idpClientCA = bundle
	bundle.set(serverConfig.idpClientCAContent)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = newCAFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	newClient := generateClientCert(t, newCACert, newCAKey)
	if err := clientHandshake(t, baseTLS, newClient, clientRoots); err != nil {
		t.Fatalf("after a reload the handshake must accept a client certificate of the new IdP CA: %v", err)
	}
	oldClient := generateClientCert(t, oldCACert, oldCAKey)
	if err := clientHandshake(t, baseTLS, oldClient, clientRoots); err == nil {
		t.Fatal("after a reload the handshake must reject a client certificate of the replaced IdP CA")
	}
}

// TestConfigReloaderAdvertisesOverlappingClientCADuringHandoff verifies
// that the advertised client CA set carries the old IdP CA until the new
// handler publishes: a client picks its certificate from the advertised
// issuers, and before the publish the old generation's verifier still
// takes the request. After the publish the old CA leaves the list.
func TestConfigReloaderAdvertisesOverlappingClientCADuringHandoff(t *testing.T) {
	tlsConvergenceTimeout = 10 * time.Second
	t.Cleanup(func() { tlsConvergenceTimeout = 10 * time.Second })

	bundle, _, baseTLS, clientRoots := newGatedHandshakeTLSHarness(t)

	oldCAPEM, oldCACert, _ := generateCAWithCN(t, "handoff-old-ca")
	oldCAFile := filepath.Join(t.TempDir(), "idp-client-ca-old.pem")
	writeFile(t, oldCAFile, oldCAPEM)
	newCAPEM, newCACert, _ := generateCAWithCN(t, "handoff-new-ca")
	newCAFile := filepath.Join(t.TempDir(), "idp-client-ca-new.pem")
	writeFile(t, newCAFile, newCAPEM)

	initial := newReloadTestConfig(requestHeaderProvider("rh"))
	initial.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = oldCAFile
	serverConfig := newReloadTestServer(t, initial)
	serverConfig.idpClientCA = bundle
	bundle.set(serverConfig.idpClientCAContent)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = newCAFile
	writeReloadTestConfig(t, reloader.configPath, updated)

	// pin the handoff window: the hook fires when the overlap is served at
	// the handshake, and holds the publish until the probe answers
	overlapServed := make(chan struct{})
	releasePublish := make(chan struct{})
	reloader.overlapServedHook = func() {
		close(overlapServed)
		<-releasePublish
	}
	reloadDone := make(chan error, 1)
	go func() { reloadDone <- reloader.reload() }()
	select {
	case <-overlapServed:
	case <-time.After(10 * time.Second):
		t.Fatal("the reload never served the overlapping client CA bundle")
	}

	hasOld, hasNew := false, false
	for _, subject := range handshakeAcceptableCASubjects(t, baseTLS, clientRoots) {
		hasOld = hasOld || bytes.Equal(subject, oldCACert.RawSubject)
		hasNew = hasNew || bytes.Equal(subject, newCACert.RawSubject)
	}
	if !hasOld {
		t.Fatal("the handoff must keep advertising the old IdP client CA while the old generation still serves")
	}
	if !hasNew {
		t.Fatal("the handoff must advertise the new IdP client CA before the publish")
	}

	close(releasePublish)
	select {
	case err := <-reloadDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the reload never completed after the handoff window")
	}

	hasOld, hasNew = false, false
	for _, subject := range handshakeAcceptableCASubjects(t, baseTLS, clientRoots) {
		hasOld = hasOld || bytes.Equal(subject, oldCACert.RawSubject)
		hasNew = hasNew || bytes.Equal(subject, newCACert.RawSubject)
	}
	if hasOld {
		t.Fatal("the old IdP client CA must leave the advertised list once the new generation publishes")
	}
	if !hasNew {
		t.Fatal("the new IdP client CA must stay advertised after the publish")
	}
}

// TestConfigReloaderRejectsInvalidSessionSecrets verifies that a rotation
// of the session secrets file to key material the cookie codec cannot use
// is rejected at construction and the serving store keeps decoding
// cookies signed with the previous keys.
func TestConfigReloaderRejectsInvalidSessionSecrets(t *testing.T) {
	tests := []struct {
		name string
		auth string
		enc  string
	}{
		{"encryption key of unusable length", strings.Repeat("a", 32), strings.Repeat("b", 15)},
		{"empty encryption key", strings.Repeat("a", 32), ""},
		{"empty authentication key", "", strings.Repeat("b", 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deps := &OAuthProcessDependencies{BootstrapUserDataGetter: disabledBootstrapUser{}}
			secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
			writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

			initial := newReloadTestConfig(denyAllProvider("first"))
			initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
			decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
			if err != nil {
				t.Fatal(err)
			}
			// the serving generation is built through the real constructor, so
			// its resolved key material is what its store consumes
			extra, err := newExtraOAuthConfig(deps, decoded.OAuthConfig)
			if err != nil {
				t.Fatal(err)
			}
			serverConfig := &OAuthServerConfig{ExtraOAuthConfig: *extra}
			path := filepath.Join(t.TempDir(), "oauth-config.yaml")
			writeReloadTestConfig(t, path, initial)
			reloader := NewConfigReloader(path, deps, serverConfig, decoded)

			servingStore := session.NewStore("ssn", false, extra.resolvedSessionSecrets...)
			rec := httptest.NewRecorder()
			if err := servingStore.Put(rec, session.Values{"user": "alice"}); err != nil {
				t.Fatal(err)
			}
			cookie := rec.Header().Get("Set-Cookie")

			writeSessionSecretsFile(t, secretsFile, tt.auth, tt.enc)
			appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
			rejectedBefore := reloadCounterValue(t, metrics.ConfigReloadRejected)
			if err := reloader.reload(); err != nil {
				t.Fatal(err)
			}
			if got := reloadCounterValue(t, metrics.ConfigReloadApplied); got != appliedBefore {
				t.Fatalf("a rotation to unusable key material must not be applied, got %d applied outcomes", got-appliedBefore)
			}
			if got := reloadCounterValue(t, metrics.ConfigReloadRejected); got != rejectedBefore+1 {
				t.Fatalf("a rotation to unusable key material must be rejected, got %d rejected outcomes", got-rejectedBefore)
			}

			req := httptest.NewRequest("GET", "/", nil)
			req.Header.Set("Cookie", cookie)
			if user, ok := servingStore.Get(req).GetString("user"); !ok || user != "alice" {
				t.Fatal("a rejected secrets rotation must keep the serving key material decodable")
			}
			if !reflect.DeepEqual(extra.resolvedSessionSecrets, reloader.currentSessionSecrets) {
				t.Fatal("a rejected secrets rotation must leave the serving key material as the reload baseline")
			}
		})
	}
}

// TestSessionSecretsSkipUnusableFallbackPair verifies that a fallback
// pair the cookie codec cannot build does not reject the whole file: the
// store treated it as a lost old cookie and the server served such a file
// before the reload path. The primary pair stays strict, and the skipped
// pair leaves the resolved material.
func TestSessionSecretsSkipUnusableFallbackPair(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	// a valid primary pair, a fallback pair with an unusable encryption
	// key
	writeSessionSecretsPairs(t, secretsFile,
		[2]string{strings.Repeat("c", 32), strings.Repeat("d", 32)},
		[2]string{strings.Repeat("e", 32), strings.Repeat("f", 15)})
	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	if got := reloadCounterValue(t, metrics.ConfigReloadApplied) - appliedBefore; got != 1 {
		t.Fatalf("an unusable fallback pair must not reject the file the server served before, got %d applied outcomes", got)
	}
	want := [][]byte{[]byte(strings.Repeat("c", 32)), []byte(strings.Repeat("d", 32))}
	if !reflect.DeepEqual(reloader.currentSessionSecrets, want) {
		t.Fatal("the resolved material keeps the primary pair only, the unavailable fallback leaves it")
	}
}
