package oauthserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	goruntime "runtime"

	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	kclientset "k8s.io/client-go/kubernetes"
	fakekube "k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	rest "k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/component-base/metrics/legacyregistry"

	configv1 "github.com/openshift/api/config/v1"
	oauthv1 "github.com/openshift/api/oauth/v1"
	osinv1 "github.com/openshift/api/osin/v1"
	userapi "github.com/openshift/api/user/v1"
	fakeoauthclient "github.com/openshift/client-go/oauth/clientset/versioned/fake"
	fakeuserclient "github.com/openshift/client-go/user/clientset/versioned/fake"
	userinformer "github.com/openshift/client-go/user/informers/externalversions"
	bootstrap "github.com/openshift/library-go/pkg/authentication/bootstrapauthenticator"
	"github.com/openshift/library-go/pkg/config/helpers"
	usercache "github.com/openshift/library-go/pkg/oauth/usercache"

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
	deps.ServiceAccountClientGetters = NewServiceAccountClientGetters(
		kubeClientset.CoreV1(),
		kubeClientset.CoreV1().Events(""),
		nil, // the route client is only read when resolving route references, which these tests never do
		deps.OAuthClientClient,
	)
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
	// construction on a malformed CA block: a permanent rejection, a
	// missing file would be transient and reach the retry loop
	badCAFile := filepath.Join(t.TempDir(), "idp-client-ca-bad.pem")
	writeFile(t, badCAFile, []byte("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"))
	updated := newReloadTestConfig(requestHeaderProvider("first"), requestHeaderProvider("second"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = caFile
	updated.OAuthConfig.IdentityProviders[1].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = badCAFile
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

// TestConfigReloaderSkipBaselineIsServingStoreKeys verifies that the skip
// comparison uses the key material the serving store was built from, not a
// fresh read taken at another time: a rotation that happened and was
// reverted between the store construction and the reloader creation must
// not turn an unchanged configuration into a reload.
func TestConfigReloaderSkipBaselineIsServingStoreKeys(t *testing.T) {
	deps := &OAuthProcessDependencies{BootstrapUserDataGetter: disabledBootstrapUser{}}
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	// the serving store is built through the real constructor, which
	// resolves the key material the store consumes
	extra, err := newExtraOAuthConfig(deps, decoded.OAuthConfig)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &OAuthServerConfig{ExtraOAuthConfig: *extra}

	// rotate after the store was built, and revert before the reloader
	// reads anything: only a baseline captured with the construction can
	// prove the file unchanged
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("c", 32), strings.Repeat("d", 32))
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, deps, serverConfig, decoded)
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	reloadCounterDelta(t, metrics.ConfigReloadSkipped, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})
	if got := reloadCounterValue(t, metrics.ConfigReloadApplied); got != appliedBefore {
		t.Fatalf("an unchanged secrets file must skip, got %d applied outcomes", got-appliedBefore)
	}
}

// TestConfigReloaderRunAppliesSecretsFileRotation verifies that a
// rotation of the session secrets file alone reaches reload through Run:
// the watcher observes the secrets file of the serving generation, so the
// rotation applies without an event on the config file.
func TestConfigReloaderRunAppliesSecretsFileRotation(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile

	// the serving generation must come from the real construction path, so
	// the store keys and the skip baseline are the key material of the file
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

	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

	ctx := t.Context()
	// readiness, observable through the outcome metric: the first skip is
	// the initial reload of the equal config, the second proves the secrets
	// file is under watch and its events reach reload. The counter belongs
	// to the process-wide registry, so the baseline must be read before the
	// watcher starts: the initial skip would otherwise land in it.
	skippedBase := reloadCounterValue(t, metrics.ConfigReloadSkipped)
	go reloader.Run(ctx)

	deadline := time.Now().Add(10 * time.Second)
	waitSkippedOutcomes(t, skippedBase, 1, deadline)
	// the registration signal of this watcher: a same-key rewrite before
	// it produces no event and the registration recheck sees unchanged keys
	for reloader.currentWatchedSecretsPath() != secretsFile {
		if time.Now().After(deadline) {
			t.Fatal("the session secrets file was never registered for watching")
		}
		time.Sleep(10 * time.Millisecond)
	}
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))
	waitSkippedOutcomes(t, skippedBase, 2, deadline)

	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("c", 32), strings.Repeat("d", 32))

	for reloadCounterValue(t, metrics.ConfigReloadApplied) == appliedBefore {
		if time.Now().After(deadline) {
			t.Fatal("a rotation of the session secrets file alone must apply without an event on the config file")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestConfigReloaderMatchesSecretsEventsOnNormalizedPath verifies that
// secrets events are matched and re-armed against the path fsnotify
// reports, the cleaned one: a configured path with redundant segments
// must not lose the rotation events of an atomic replacement, and the
// watch must survive the replacement for a second rotation.
func TestConfigReloaderMatchesSecretsEventsOnNormalizedPath(t *testing.T) {
	dir := t.TempDir()
	// the redundant ./ segment is the case fsnotify normalizes away
	secretsFile := dir + "/./session-secrets.yaml"
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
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
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go reloader.Run(ctx)

	// the registration signal carries the normalized path
	deadline := time.Now().Add(10 * time.Second)
	for reloader.currentWatchedSecretsPath() != filepath.Clean(secretsFile) {
		if time.Now().After(deadline) {
			t.Fatal("the session secrets file was never registered for watching")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// two atomic replacements in a row: the first proves the event of a
	// normalized name is recognized as a secrets event and the watch is
	// re-armed, the second proves the re-arm actually happened
	for i, keys := range [][2]string{
		{strings.Repeat("c", 32), strings.Repeat("d", 32)},
		{strings.Repeat("e", 32), strings.Repeat("f", 32)},
	} {
		appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
		tmp := filepath.Join(dir, "rotation.tmp")
		writeSessionSecretsFile(t, tmp, keys[0], keys[1])
		if err := os.Rename(tmp, secretsFile); err != nil {
			t.Fatal(err)
		}
		for reloadCounterValue(t, metrics.ConfigReloadApplied) == appliedBefore {
			if time.Now().After(deadline) {
				t.Fatalf("atomic secrets replacement %d must apply through the re-armed watch", i+1)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// TestConfigureTransportValidatesProxyCABeforeConstructing verifies that
// a missing or invalid proxy CA file fails construction before the vendor
// controller is created: the vendor constructor starts its workqueue
// goroutine before reading the file, so a failure after construction
// would leak one goroutine per retry.
func TestConfigureTransportValidatesProxyCABeforeConstructing(t *testing.T) {
	caDir := t.TempDir()
	proxyCAPEM, _, _ := generateCA(t)
	malformed := string(proxyCAPEM) + "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"
	tests := []struct {
		name string
		file func(t *testing.T) string
	}{
		{"missing file", func(t *testing.T) string { return filepath.Join(caDir, "missing.pem") }},
		{"malformed certificate block", func(t *testing.T) string {
			path := filepath.Join(caDir, "malformed.pem")
			writeFile(t, path, []byte(malformed))
			return path
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := goruntime.NumGoroutine()
			for i := 0; i < 5; i++ {
				_, err := configureTransport(tt.file(t))
				if err == nil {
					t.Fatal("an invalid proxy CA file must fail construction")
				}
				if tt.name == "missing file" && !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("a missing proxy CA file must keep its cause for the transient classification, got %v", err)
				}
			}
			waitForGoroutineCount(t, before)
		})
	}
}

// waitForGoroutineCount polls until the process runs at most the given
// number of goroutines, so a leaked watcher shows as a timeout instead of
// a count assertion that races winding-down goroutines.
func waitForGoroutineCount(t *testing.T, atMost int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for goruntime.NumGoroutine() > atMost {
		if time.Now().After(deadline) {
			t.Fatalf("expected at most %d goroutines, got %d", atMost, goruntime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestConfigReloaderRejectedCandidateStopsProxyCAWatcher verifies that a
// candidate rejected after construction stops the proxy CA watcher it
// created: the vendor controller shuts its workqueue down only from Run,
// so a rejection that never runs the hook must discard it against a
// cancelled context instead of leaking the goroutine.
func TestConfigReloaderRejectedCandidateStopsProxyCAWatcher(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	proxyCAPEM, _, _ := generateCA(t)
	caFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
	writeFile(t, caFile, proxyCAPEM)
	// a valid proxy CA passes construction, an unknown grant method fails
	// handler construction: the rejection happens after the watcher exists
	rejected := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	rejected.OAuthConfig.GrantConfig.Method = "invalid"
	rejected.OAuthConfig.ProxyTrustedCA = caFile
	writeReloadTestConfig(t, reloader.configPath, rejected)

	before := goruntime.NumGoroutine()
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	waitForGoroutineCount(t, before)

	assertSingleProviderGeneration(t, serverConfig.oauthHandler)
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

// watchCycle owns one watchConfigFile run so the test can stop and join
// it exactly once. Wait loops poll the run without consuming its result,
// and join keeps the same result for the cleanup call, so an error return
// is never discarded and a failed assertion never leaks the watcher.
type watchCycle struct {
	stop     chan struct{}
	result   chan error
	exitedCh chan struct{}
	joinOnce sync.Once
	err      error
}

// startWatchCycle runs run in its own goroutine. Every call gets a fresh
// stop channel, so watch cycles stay independent.
func startWatchCycle(run func(stopCh <-chan struct{}) error) *watchCycle {
	w := &watchCycle{
		stop:     make(chan struct{}),
		result:   make(chan error, 1),
		exitedCh: make(chan struct{}),
	}
	go func() {
		w.result <- run(w.stop)
		close(w.exitedCh)
	}()
	return w
}

// exited reports a run that returned before the test stopped it. It
// consumes nothing, join still owns the result.
func (w *watchCycle) exited() bool {
	select {
	case <-w.exitedCh:
		return true
	default:
		return false
	}
}

// failure explains an unexpected exit, or returns nil while the run is
// alive. An error return of the run passes through as is, an unsolicited
// exit without one gets a placeholder error.
func (w *watchCycle) failure(what string) error {
	if !w.exited() {
		return nil
	}
	if err := w.join(); err != nil {
		return err
	}
	return fmt.Errorf("%s exited before the test stopped it", what)
}

// join stops the run and returns its result. It is idempotent, so the
// cleanup can stop and join a run the test already stopped, or a run whose
// result a wait loop already consumed through failure.
func (w *watchCycle) join() error {
	w.joinOnce.Do(func() {
		close(w.stop)
		w.err = <-w.result
	})
	return w.err
}

// TestConfigReloaderRewatchesSecretsFileAfterWatchRestart verifies that a
// restart of the file watch re-arms the session secrets watch too: the
// tracked path must describe the current watcher, not the previous one.
func TestConfigReloaderRewatchesSecretsFileAfterWatchRestart(t *testing.T) {
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile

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

	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

	// first watch cycle: stop it cleanly, as a retry of the Run loop would.
	// The counter belongs to the process-wide registry, so the baseline
	// must be read before the watcher starts: the initial skip would
	// otherwise land in it
	skippedBase := reloadCounterValue(t, metrics.ConfigReloadSkipped)
	first := startWatchCycle(reloader.watchConfigFile)
	// a failed readiness assertion must not leak the watcher: the cleanup
	// stops and joins the run even then
	t.Cleanup(func() {
		if err := first.join(); err != nil {
			t.Errorf("the first watch cycle failed: %v", err)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for reloadCounterValue(t, metrics.ConfigReloadSkipped) < skippedBase+1 {
		if err := first.failure("the first watch cycle"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the first watch cycle never reloaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := first.join(); err != nil {
		t.Fatalf("the first watch cycle failed on its way out: %v", err)
	}

	// second watch cycle on a fresh watcher: its exit reports itself through
	// the wait loops, not as a rotation timeout
	second := startWatchCycle(reloader.watchConfigFile)
	t.Cleanup(func() {
		if err := second.join(); err != nil {
			t.Errorf("the second watch cycle failed: %v", err)
		}
	})
	for reloadCounterValue(t, metrics.ConfigReloadSkipped) < skippedBase+2 {
		if err := second.failure("the second watch cycle"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the second watch cycle never reloaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// the second cycle reloads before it registers the secrets watch: a
	// rotation in that gap produces no event, so the write waits for this
	// watcher's registration, not the previous one's
	for reloader.currentWatchedSecretsPath() != secretsFile {
		if err := second.failure("the second watch cycle"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the second watch cycle never registered the secrets file")
		}
		time.Sleep(10 * time.Millisecond)
	}

	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("c", 32), strings.Repeat("d", 32))
	for reloadCounterValue(t, metrics.ConfigReloadApplied) == appliedBefore {
		if err := second.failure("the second watch cycle"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("after a watch restart the secrets file must still be watched")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := second.join(); err != nil {
		t.Fatalf("the second watch cycle failed on its way out: %v", err)
	}
}

// TestConfigReloaderRetriesTransientConstructionFailure verifies that a
// construction failure caused by a referenced file that does not exist yet
// reaches the watcher retry loop: reload returns an error, and once the
// file appears the same configuration applies without a new write to the
// config file.
func TestConfigReloaderRetriesTransientConstructionFailure(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	assertSingleProviderGeneration(t, serverConfig.oauthHandler)

	caDir := t.TempDir()
	caFile := filepath.Join(caDir, "idp-client-ca.pem")
	updated := newReloadTestConfig(requestHeaderProvider("rh"))
	updated.OAuthConfig.IdentityProviders[0].Provider.Object.(*osinv1.RequestHeaderIdentityProvider).ClientCA = caFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err == nil {
		t.Fatal("a candidate referencing a file that does not exist yet must return an error so the retry loop re-attempts")
	}

	// the retry attempt: no new config file event, only the referenced file
	// appeared on disk
	proxyCAPEM, _, _ := generateCA(t)
	writeFile(t, caFile, proxyCAPEM)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	if content := serverConfig.idpClientCA.CurrentCABundleContent(); !strings.Contains(string(content), "BEGIN CERTIFICATE") {
		t.Fatalf("the retried candidate must apply once its file appears, got advertised bundle %q", content)
	}
}

// TestConfigReloaderRetriesHTPasswdFileAppearance verifies that a missing
// htpasswd file keeps the transient classification on its way out of the
// password authenticator constructor: the error wrapping preserves
// fs.ErrNotExist, so a file that appears later retries instead of leaving
// the old configuration serving until the next config file event.
func TestConfigReloaderRetriesHTPasswdFileAppearance(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	assertSingleProviderGeneration(t, serverConfig.oauthHandler)

	htpasswdFile := filepath.Join(t.TempDir(), "users.htpasswd")
	// both providers belong to the original candidate: the retry must
	// publish this candidate itself, so a regression that keeps the old
	// generation serving cannot pass behind a later config write
	updated := newReloadTestConfig(htpasswdProvider("htpasswd", htpasswdFile), denyAllProvider("first"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err == nil {
		t.Fatal("a candidate referencing an htpasswd file that does not exist yet must return an error so the retry loop re-attempts")
	}

	// htpasswd -n -b "user1" "password"
	writeFile(t, htpasswdFile, []byte("user1:$apr1$6TMtuxUJ$0M76TkGjp0qVg/e7rfk22.\n"))
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	// the observable is the swapped login generation of the retried
	// candidate: the selection page names the htpasswd provider, with no
	// new write to the config file
	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "htpasswd") {
		t.Fatalf("expected the selection page to name the htpasswd provider after the file appeared, got %d", rec.Code)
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

// TestWatchConfigFilePropagatesInitialReloadError verifies that a read or
// decode failure of the initial check reaches the retry loop instead of
// being logged away.
func TestWatchConfigFilePropagatesInitialReloadError(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	if err := os.WriteFile(reloader.configPath, []byte("not a config"), 0600); err != nil {
		t.Fatal(err)
	}
	// stop closes on its own: if the initial check wrongly passes, the
	// watch loop exits through it instead of hanging the test
	stop := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		close(stop)
	}()
	if err := reloader.watchConfigFile(stop); err == nil {
		t.Fatal("an undecodable config file must fail the initial check, so the retry loop re-reads it")
	}
}

// TestHandleWatchEventPropagatesReloadError verifies that a reload failure
// on a watch event is returned: a file that becomes readable without a new
// event must still be re-read by the retry loop.
func TestHandleWatchEventPropagatesReloadError(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Logf("closing the test watcher failed: %v", err)
		}
	}()

	if err := os.WriteFile(reloader.configPath, []byte("not a config"), 0600); err != nil {
		t.Fatal(err)
	}
	event := fsnotify.Event{Name: reloader.configPath, Op: fsnotify.Write}
	if err := reloader.handleWatchEvent(event, w, reloader.configPath); err == nil {
		t.Fatal("a reload failure on a watch event must reach the retry loop")
	}

	// the update path: a decodable file must reload cleanly
	writeReloadTestConfig(t, reloader.configPath, newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second")))
	if err := reloader.handleWatchEvent(event, w, reloader.configPath); err != nil {
		t.Fatalf("a decodable file must reload cleanly, got %v", err)
	}
}

// TestConfigReloaderSkipsEqualConfigAfterConstruction verifies that an
// identical re-read skips the reload when the initial configuration went
// through the real construction path, which fills in Provider.Object.
func TestConfigReloaderSkipsEqualConfigAfterConstruction(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServerConfig(t, initial)
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	// the startup path: construction fills in the provider objects on the
	// same decoded instance the reloader keeps, as the command wiring does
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

	reloaderPath := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, reloaderPath, initial)
	reloader := NewConfigReloader(reloaderPath, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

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
		t.Fatalf("an identical re-read after construction must not swap the handler, got %d", rec.Code)
	}
}

// TestConfigReloaderSkipsEqualConfigAfterUpdate verifies that an identical
// re-read skips the reload after a valid update was applied, so the serving
// baseline stays comparable with a fresh decode.
func TestConfigReloaderSkipsEqualConfigAfterUpdate(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	// a first, real update: a second provider
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	// a sentinel handler proves the absence of a swap: re-reading the same
	// file must leave it serving
	sentinel := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	serverConfig.oauthHandler.publish(&generation{
		handler:          sentinel,
		preservedHeaders: headers.List(&updated.OAuthConfig),
	})

	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusTeapot {
		t.Fatalf("an identical re-read after an update must not swap the handler, got %d", rec.Code)
	}
}

// TestRecordEventReferencesReportingPod verifies that outcome events carry
// a complete involved-object reference: Kubernetes rejects a namespaced
// event whose reference is empty or in another namespace.
func TestRecordEventReferencesReportingPod(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	reloader.eventNamespace = "test"
	reloader.podName = "oauth-server-5"

	reloader.recordEvent(corev1.EventTypeNormal, "OAuthConfigReloaded", "test message")

	events := reloadTestEvents(t, serverConfig)
	if len(events) != 1 {
		t.Fatalf("expected one event, got %d", len(events))
	}
	ref := events[0].InvolvedObject
	if ref.Kind != "Pod" || ref.APIVersion != "v1" {
		t.Fatalf("event must reference the reporting pod, got kind %s %s", ref.APIVersion, ref.Kind)
	}
	if ref.Namespace != events[0].Namespace || ref.Name == "" {
		t.Fatalf("event reference must be complete and in the event namespace, got namespace %q name %q", ref.Namespace, ref.Name)
	}
}

// ctxCapturingEvents records the context one event creation received,
// and the cancellation state it saw while running: after recordEvent
// returns, the deferred cancel of the derived timeout has already run,
// which would mask a context no server shutdown can cancel.
type ctxCapturingEvents struct {
	corev1client.EventInterface
	gotCtx    context.Context
	gotCtxErr error
}

func (e *ctxCapturingEvents) Create(ctx context.Context, event *corev1.Event, opts metav1.CreateOptions) (*corev1.Event, error) {
	e.gotCtx = ctx
	e.gotCtxErr = ctx.Err()
	return e.EventInterface.Create(ctx, event, opts)
}

// ctxCapturingCoreV1 serves the capturing events client for every
// namespace, the rest delegates to the embedded interface.
type ctxCapturingCoreV1 struct {
	corev1client.CoreV1Interface
	events corev1client.EventInterface
}

func (c *ctxCapturingCoreV1) Events(namespace string) corev1client.EventInterface {
	return c.events
}

type ctxCapturingClient struct {
	kclientset.Interface
	coreV1 *ctxCapturingCoreV1
}

func (c *ctxCapturingClient) CoreV1() corev1client.CoreV1Interface {
	return c.coreV1
}

// TestRecordEventBoundsEventCreation verifies that event creation runs on
// a context derived from the process context and bounded by a deadline: a
// slow creation must not stall the watcher goroutine indefinitely.
func TestRecordEventBoundsEventCreation(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	reloader.eventNamespace = "test"

	capturing := &ctxCapturingEvents{EventInterface: serverConfig.ExtraOAuthConfig.Process.KubeClient.CoreV1().Events("test")}
	reloader.deps.KubeClient = &ctxCapturingClient{
		Interface: serverConfig.ExtraOAuthConfig.Process.KubeClient,
		coreV1:    &ctxCapturingCoreV1{CoreV1Interface: serverConfig.ExtraOAuthConfig.Process.KubeClient.CoreV1(), events: capturing},
	}

	runCtx, cancel := context.WithCancel(context.Background())
	reloader.runCtx = runCtx
	cancel()
	reloader.recordEvent(corev1.EventTypeNormal, "OAuthConfigReloaded", "test message")

	if capturing.gotCtx == nil {
		t.Fatal("event creation must receive the derived context")
	}
	if capturing.gotCtxErr == nil {
		t.Fatal("event creation must already see the cancelled process context, so a server shutdown cancels a pending creation")
	}
	if _, ok := capturing.gotCtx.Deadline(); !ok {
		t.Fatal("event creation must run on a context with a deadline, so a slow call cannot stall the watcher goroutine")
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

// reloadCounterValue counts the process-wide registry, so readiness
// waits measure deltas from the base the run started with, never
// absolute values.
func waitSkippedOutcomes(t *testing.T, base, delta int, deadline time.Time) {
	t.Helper()
	target := base + delta
	for reloadCounterValue(t, metrics.ConfigReloadSkipped) < target {
		if time.Now().After(deadline) {
			t.Fatalf("expected at least %d skipped outcomes, got %d", target, reloadCounterValue(t, metrics.ConfigReloadSkipped))
		}
		time.Sleep(10 * time.Millisecond)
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

// TestConfigReloaderRecordsRejectedOutcome verifies that a rejected
// candidate reports itself as a Warning event carrying the serving
// configuration digest.
func TestConfigReloaderRecordsRejectedOutcome(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)
	reloader.eventNamespace = "test"

	// a session secrets rotation to unusable key material fails candidate
	// construction, so the rejection leaves the serving generation untouched
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	updated := newReloadTestConfig(denyAllProvider("first"))
	updated.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	writeReloadTestConfig(t, reloader.configPath, updated)
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 15))
	reloadCounterDelta(t, metrics.ConfigReloadRejected, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})

	events := reloadTestEvents(t, serverConfig)
	if len(events) != 1 {
		t.Fatalf("expected one rejection event, got %d", len(events))
	}
	event := events[0]
	if event.Reason != "OAuthConfigRejected" || event.Type != "Warning" {
		t.Fatalf("unexpected rejection event %s %s", event.Type, event.Reason)
	}
	if !strings.Contains(event.Message, oauthConfigDigest(reloader.current)) {
		t.Fatal("rejection event message does not carry the serving configuration digest")
	}
}

// TestConfigReloaderDecidesWithoutEventSink verifies that a reloader whose
// process carries no kube client still rejects unusable candidates: a
// mounted service account alone must not gate the reload decision.
func TestConfigReloaderDecidesWithoutEventSink(t *testing.T) {
	deps := &OAuthProcessDependencies{BootstrapUserDataGetter: disabledBootstrapUser{}}
	secretsFile := filepath.Join(t.TempDir(), "session-secrets.yaml")
	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 32))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFile
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	extra, err := newExtraOAuthConfig(deps, decoded.OAuthConfig)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &OAuthServerConfig{ExtraOAuthConfig: *extra}
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, deps, serverConfig, decoded)
	reloader.eventNamespace = "test"

	writeSessionSecretsFile(t, secretsFile, strings.Repeat("a", 32), strings.Repeat("b", 15))
	reloadCounterDelta(t, metrics.ConfigReloadRejected, func() {
		if err := reloader.reload(); err != nil {
			t.Fatal(err)
		}
	})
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

// TestSyncSessionSecretsWatchAppliesRotationInRegistrationGap verifies
// that a rotation of the session secrets file that happens between the
// read inside reload and the watch registration is still applied: the
// rotation produced no fsnotify event, so nothing else would carry it.
func TestSyncSessionSecretsWatchAppliesRotationInRegistrationGap(t *testing.T) {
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
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, initial))
	if err != nil {
		t.Fatal(err)
	}
	reloader := NewConfigReloader(filepath.Join(t.TempDir(), "oauth-config.yaml"), serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)
	writeReloadTestConfig(t, reloader.configPath, initial)
	cookie := loginForSessionCookie(t, serverConfig.oauthHandler)

	// the read inside reload consumes the original material
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	// the rotation lands in the registration gap: after the read, before
	// any watch exists that could report it. The old key stays as a
	// fallback, so the serving store change is observable on the cookie.
	writeSessionSecretsPairs(t, secretsFile, [2]string{newAuth, newEnc}, [2]string{oldAuth, oldEnc})

	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Logf("closing the test watcher failed: %v", err)
		}
	}()
	if err := reloader.syncSessionSecretsWatch(w); err != nil {
		t.Fatal(err)
	}

	if !authorizeWithSessionCookie(t, serverConfig.oauthHandler, cookie) {
		t.Fatal("a rotation inside the registration gap must reach the serving generation the cookie authenticates through")
	}
}

// flakyBootstrapUser fails its IsEnabled call while failing is set, the
// state of a Kubernetes API that answers errors before it recovers.
type flakyBootstrapUser struct {
	failing atomic.Bool
}

var _ bootstrap.BootstrapUserDataGetter = &flakyBootstrapUser{}

func (f *flakyBootstrapUser) IsEnabled() (bool, error) {
	if f.failing.Load() {
		return false, errors.New("the server is currently unable to handle the request")
	}
	return false, nil
}

func (f *flakyBootstrapUser) Get() (*bootstrap.BootstrapUserData, bool, error) {
	return nil, false, nil
}

// TestConfigReloaderRetriesRejectedSecretsFileRepair verifies that a
// rejected candidate whose session secrets file exists but does not
// validate stays pending on that file: repairing the file alone applies
// the candidate, without a new event on the config file. A missing file
// already reaches the retry loop through fs.ErrNotExist, an unreadable
// one does not.
func TestConfigReloaderRetriesRejectedSecretsFileRepair(t *testing.T) {
	secretsFileA := filepath.Join(t.TempDir(), "session-secrets-a.yaml")
	writeSessionSecretsFile(t, secretsFileA, strings.Repeat("a", 32), strings.Repeat("b", 32))
	// the incomplete YAML of a file written mid-rotation
	secretsFileB := filepath.Join(t.TempDir(), "session-secrets-b.yaml")
	writeFile(t, secretsFileB, []byte("secrets: ["))

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFileA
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
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go reloader.Run(ctx)

	// readiness: the serving secrets file is under watch
	deadline := time.Now().Add(10 * time.Second)
	for reloader.currentWatchedSecretsPath() != filepath.Clean(secretsFileA) {
		if time.Now().After(deadline) {
			t.Fatal("the serving session secrets file was never registered for watching")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// the candidate points the generation at a file that exists but does
	// not validate: construction rejects it, the serving generation keeps
	// deciding on the material of A. The baselines must be read before the
	// write: the watcher can record the rejection before a later read.
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	updated.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFileB
	rejectedBefore := reloadCounterValue(t, metrics.ConfigReloadRejected)
	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	writeReloadTestConfig(t, reloader.configPath, updated)
	for reloadCounterValue(t, metrics.ConfigReloadRejected) == rejectedBefore {
		if time.Now().After(deadline) {
			t.Fatal("the candidate with an unusable secrets file was never rejected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := reloadCounterValue(t, metrics.ConfigReloadApplied); got != appliedBefore {
		t.Fatalf("a rejected candidate must not be applied, got %d applied outcomes", got-appliedBefore)
	}
	if got := reloader.currentWatchedSecretsPath(); got != filepath.Clean(secretsFileA) {
		t.Fatalf("the serving watch must stay on the serving file, got %q", got)
	}
	// the candidate's file is actually registered, not only recorded: the
	// repair then lands in no blind window, a watched event or the
	// registration recheck carries it
	for reloader.currentRegisteredPendingPath() != filepath.Clean(secretsFileB) {
		if time.Now().After(deadline) {
			t.Fatal("the rejected candidate's secrets file was never registered for watching")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// the repair of B alone, no new event on the config file, applies the
	// pending candidate
	writeSessionSecretsFile(t, secretsFileB, strings.Repeat("c", 32), strings.Repeat("d", 32))
	for reloadCounterValue(t, metrics.ConfigReloadApplied) == appliedBefore {
		if time.Now().After(deadline) {
			t.Fatal("repairing the pending candidate's secrets file must apply the candidate")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := reloader.currentWatchedSecretsPath(); got != filepath.Clean(secretsFileB) {
		t.Fatalf("after the repair the serving watch must sit on the applied file, got %q", got)
	}
	if got := reloader.currentPendingSecretsPath(); got != "" {
		t.Fatalf("an applied candidate leaves nothing pending, got %q", got)
	}
	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "second") {
		t.Fatalf("expected the selection page naming the second provider after the repair, got %d %s", rec.Code, rec.Body.String())
	}
}

// newPendingSecretsReloader builds a server that serves the valid
// secrets file servingFile, then rejects a candidate that points the
// generation at an unusable file the caller wrote. It returns the
// reloader with the candidate pending on that file.
func newPendingSecretsReloader(t *testing.T, servingFile, unusableFile string) (*configReloader, *OAuthServerConfig) {
	t.Helper()

	initial := newReloadTestConfig(denyAllProvider("first"))
	initial.OAuthConfig.SessionConfig.SessionSecretsFile = servingFile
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
	path := filepath.Join(t.TempDir(), "oauth-config.yaml")
	writeReloadTestConfig(t, path, initial)
	reloader := NewConfigReloader(path, serverConfig.ExtraOAuthConfig.Process, serverConfig, decoded)

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	updated.OAuthConfig.SessionConfig.SessionSecretsFile = unusableFile
	writeReloadTestConfig(t, path, updated)
	rejectedBefore := reloadCounterValue(t, metrics.ConfigReloadRejected)
	if err := reloader.reload(); err != nil {
		t.Fatalf("a candidate whose secrets file does not validate is a final rejection, not a retry: %v", err)
	}
	if got := reloadCounterValue(t, metrics.ConfigReloadRejected) - rejectedBefore; got != 1 {
		t.Fatalf("expected one rejected outcome, got %d", got)
	}
	if got := reloader.currentPendingSecretsPath(); got != filepath.Clean(unusableFile) {
		t.Fatalf("the rejected candidate must stay pending on the file it references, got %q", got)
	}
	return reloader, serverConfig
}

// watchFileListed reports whether the fsnotify watcher watches the path:
// the list is the observable of the registration decisions of the sync.
func watchFileListed(t *testing.T, w *fsnotify.Watcher, path string) bool {
	t.Helper()
	for _, watched := range w.WatchList() {
		if watched == path {
			return true
		}
	}
	return false
}

// TestSyncPendingSecretsWatchRechecksRepairInRegistrationGap verifies
// that a repair of the pending file that lands before its registration
// still applies: the repair produced no event, and the registration
// recheck is the only carrier of it.
func TestSyncPendingSecretsWatchRechecksRepairInRegistrationGap(t *testing.T) {
	secretsFileA := filepath.Join(t.TempDir(), "session-secrets-a.yaml")
	writeSessionSecretsFile(t, secretsFileA, strings.Repeat("a", 32), strings.Repeat("b", 32))
	// the incomplete YAML of a file written mid-rotation
	secretsFileB := filepath.Join(t.TempDir(), "session-secrets-b.yaml")
	writeFile(t, secretsFileB, []byte("secrets: ["))

	reloader, serverConfig := newPendingSecretsReloader(t, secretsFileA, secretsFileB)

	// the repair lands while no watch exists for the file: it produces no
	// event
	writeSessionSecretsFile(t, secretsFileB, strings.Repeat("c", 32), strings.Repeat("d", 32))

	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Logf("closing the test watcher failed: %v", err)
		}
	}()
	appliedBefore := reloadCounterValue(t, metrics.ConfigReloadApplied)
	if err := reloader.syncSessionSecretsWatch(w); err != nil {
		t.Fatal(err)
	}
	if got := reloadCounterValue(t, metrics.ConfigReloadApplied) - appliedBefore; got != 1 {
		t.Fatalf("a repair in the registration gap must apply through the recheck, got %d applied outcomes", got)
	}
	if got := reloader.currentWatchedSecretsPath(); got != filepath.Clean(secretsFileB) {
		t.Fatalf("the applied candidate must move the serving watch, got %q", got)
	}
	if got := reloader.currentPendingSecretsPath(); got != "" {
		t.Fatalf("an applied candidate leaves nothing pending, got %q", got)
	}
	rec := serveAuthorize(t, serverConfig.oauthHandler)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "second") {
		t.Fatalf("expected the selection page naming the second provider after the gap repair, got %d", rec.Code)
	}
}

// TestSyncPendingSecretsWatchRemovesSupersededRegistration verifies that
// a candidate that replaces the pending file of an earlier rejected
// candidate removes the earlier registration: a stale watch survives
// until the watcher closes and fires the loop for nothing.
func TestSyncPendingSecretsWatchRemovesSupersededRegistration(t *testing.T) {
	secretsFileA := filepath.Join(t.TempDir(), "session-secrets-a.yaml")
	writeSessionSecretsFile(t, secretsFileA, strings.Repeat("a", 32), strings.Repeat("b", 32))
	secretsFileB := filepath.Join(t.TempDir(), "session-secrets-b.yaml")
	writeFile(t, secretsFileB, []byte("secrets: ["))
	secretsFileC := filepath.Join(t.TempDir(), "session-secrets-c.yaml")
	writeFile(t, secretsFileC, []byte("secrets: ["))

	reloader, _ := newPendingSecretsReloader(t, secretsFileA, secretsFileB)

	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Logf("closing the test watcher failed: %v", err)
		}
	}()
	if err := reloader.syncSessionSecretsWatch(w); err != nil {
		t.Fatal(err)
	}
	if got := reloader.currentRegisteredPendingPath(); got != filepath.Clean(secretsFileB) {
		t.Fatalf("the rejected candidate's file must be registered, got %q", got)
	}
	if !watchFileListed(t, w, filepath.Clean(secretsFileB)) {
		t.Fatal("the rejected candidate's file must be under watch")
	}

	// a candidate that replaces the rejected one takes the pending path
	// over: the earlier registration is superseded
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("third"))
	updated.OAuthConfig.SessionConfig.SessionSecretsFile = secretsFileC
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	if err := reloader.syncSessionSecretsWatch(w); err != nil {
		t.Fatal(err)
	}
	if watchFileListed(t, w, filepath.Clean(secretsFileB)) {
		t.Fatal("the superseded pending file must leave the watch list")
	}
	if !watchFileListed(t, w, filepath.Clean(secretsFileC)) {
		t.Fatal("the new pending file must be under watch")
	}
	if got := reloader.currentRegisteredPendingPath(); got != filepath.Clean(secretsFileC) {
		t.Fatalf("the new pending file must be the registered one, got %q", got)
	}
}

// TestSyncPendingSecretsWatchPropagatesRegistrationFailure verifies
// that a pending file the watcher cannot register reaches the retry loop
// as an error: a repair that recreates the file can never notify a watch
// that was never installed.
func TestSyncPendingSecretsWatchPropagatesRegistrationFailure(t *testing.T) {
	secretsFileA := filepath.Join(t.TempDir(), "session-secrets-a.yaml")
	writeSessionSecretsFile(t, secretsFileA, strings.Repeat("a", 32), strings.Repeat("b", 32))
	secretsFileB := filepath.Join(t.TempDir(), "session-secrets-b.yaml")
	writeFile(t, secretsFileB, []byte("secrets: ["))

	reloader, _ := newPendingSecretsReloader(t, secretsFileA, secretsFileB)

	// the file disappears between the rejection and the registration
	if err := os.Remove(secretsFileB); err != nil {
		t.Fatal(err)
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := w.Close(); err != nil {
			t.Logf("closing the test watcher failed: %v", err)
		}
	}()
	if err := reloader.syncSessionSecretsWatch(w); err == nil || !strings.Contains(err.Error(), "error adding watch for pending session secrets file") {
		t.Fatalf("a pending file that cannot be registered must reach the retry loop naming the watch registration, got %v", err)
	}
}

// deadlineCapturingRoundTripper records the request context of the calls
// that reach it and answers NotFound, the disabled bootstrap user.
type deadlineCapturingRoundTripper struct {
	mu     sync.Mutex
	gotCtx context.Context
}

func (d *deadlineCapturingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	d.mu.Lock()
	d.gotCtx = req.Context()
	d.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusNotFound,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)),
	}, nil
}

// TestBootstrapLookupRequestCarriesDeadline verifies that the bootstrap
// lookup runs on a client with an enforced timeout: the vendored getter
// issues its request on context.TODO, so without a request-level bound a
// call the API never answers outlives the wait bound of the check and
// leaves its goroutine behind on every retry.
func TestBootstrapLookupRequestCarriesDeadline(t *testing.T) {
	transport := &deadlineCapturingRoundTripper{}
	deps, err := NewOAuthProcessDependencies(&rest.Config{Host: "https://example.com", Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deps.BootstrapUserDataGetter.IsEnabled(); err != nil {
		t.Fatal(err)
	}
	transport.mu.Lock()
	gotCtx := transport.gotCtx
	transport.mu.Unlock()
	if gotCtx == nil {
		t.Fatal("the bootstrap lookup never issued its request")
	}
	if _, ok := gotCtx.Deadline(); !ok {
		t.Fatal("the bootstrap lookup request must carry a deadline, or a hung API leaves it running past the check bound")
	}
}

// TestConfigReloaderRetriesBootstrapAPIFailure verifies that a bootstrap
// lookup that fails before its timeout, the state of a temporarily
// unavailable Kubernetes API, reaches the retry loop as an error and not
// as a final rejection, and that the recovery applies the pending
// configuration without a new event on the config file.
func TestConfigReloaderRetriesBootstrapAPIFailure(t *testing.T) {
	flaky := &flakyBootstrapUser{failing: atomic.Bool{}}
	flaky.failing.Store(true)

	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	serverConfig.ExtraOAuthConfig.Process.BootstrapUserDataGetter = flaky
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)

	rejectedBefore := reloadCounterValue(t, metrics.ConfigReloadRejected)
	if err := reloader.reload(); err == nil {
		t.Fatal("a failed bootstrap lookup must reach the retry loop as an error, not resolve as a final rejection")
	} else if got := reloadCounterValue(t, metrics.ConfigReloadRejected); got != rejectedBefore {
		t.Fatalf("a transient rejection must not count as final, got %d rejected outcomes", got-rejectedBefore)
	}

	// the API comes back: the retry applies the pending change, no new
	// event on the config file happened
	flaky.failing.Store(false)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	applied := serverConfig.oauthHandler.current.Load()
	rec := httptest.NewRecorder()
	applied.handler.ServeHTTP(rec, httptest.NewRequest("GET", reloadTestAuthorizeURL, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "second") {
		t.Fatalf("expected the selection page naming the second provider after the retry, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestConfigReloaderRetriesBootstrapCheckTimeout verifies that a reload
// rejected by a bootstrap check timeout reaches the retry loop as an
// error, and that once the API answers the retry applies the pending
// configuration without a new event on the config file.
func TestConfigReloaderRetriesBootstrapCheckTimeout(t *testing.T) {
	bootstrapCheckTimeout = 50 * time.Millisecond
	t.Cleanup(func() { bootstrapCheckTimeout = 10 * time.Second })

	blocked := blockingBootstrapUser{unblock: make(chan struct{})}
	// one idempotent release serves both paths: an assertion failure skips
	// the explicit unblock, and the blocked IsEnabled goroutine must not
	// outlive the test
	release := sync.OnceFunc(func() { close(blocked.unblock) })
	t.Cleanup(release)

	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	serverConfig.ExtraOAuthConfig.Process.BootstrapUserDataGetter = blocked
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)

	rejectedBefore := reloadCounterValue(t, metrics.ConfigReloadRejected)
	if err := reloader.reload(); err == nil {
		t.Fatal("a bootstrap check timeout must reach the retry loop as an error, not resolve as a final rejection")
	} else if got := reloadCounterValue(t, metrics.ConfigReloadRejected); got != rejectedBefore {
		t.Fatalf("a transient rejection must not count as final, got %d rejected outcomes", got-rejectedBefore)
	}

	// the API comes back: the retry applies the pending change, no new
	// event on the config file happened
	release()
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}
	applied := serverConfig.oauthHandler.current.Load()
	rec := httptest.NewRecorder()
	applied.handler.ServeHTTP(rec, httptest.NewRequest("GET", reloadTestAuthorizeURL, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "second") {
		t.Fatalf("expected the selection page naming the second provider after the retry, got %d %s", rec.Code, rec.Body.String())
	}
}

// TestDerivedRoutesClaimsAdversarialNamesSafely verifies the route claim
// over an adversarial corpus of provider names, not only over the pairs
// the reviews found. A decoder has many representations of the same value,
// so the class holds when every corpus name either claims a route that
// stays under the prefix or rejects the candidate, no claim panics, and
// the required distinct pairs never collapse onto one route. A regression
// in the canonical segment encoding turns a required distinct pair into a
// rejection or a shared route, and this test fails.
// The colliding pairs join to one cleaned path, so only a shared registry
// can catch them: there the second claim must reject, while the distinct
// pairs must claim together on one registry.
func TestDerivedRoutesClaimsAdversarialNamesSafely(t *testing.T) {
	corpus := []string{
		"abc", "a%62c", "a%2562c",
		"a b", "a%20b", "a+b",
		"a/b", "a%2Fb", "a//b",
		".", "..", "a/..", "../a",
		"{a}", "a{b}c", "{", "}",
		"café", "caf%C3%A9",
		"a\tb", "a\nb",
		"ABC", "abc", "",
	}
	requiredDistinct := [][2]string{
		{"abc", "a%62c"},
		{"a b", "a%20b"},
		{"a/b", "a%2Fb"},
		{"café", "caf%C3%A9"},
		{"ABC", "abc"},
	}
	requiredRejected := []string{"", ".", "..", "a/..", "../a", "a/../b"}
	// pairs whose segments join to the same cleaned path: a fresh registry
	// per name accepts both, only a shared registry exposes the collision
	requiredColliding := [][2]string{
		{"a/b", "a//b"},
	}

	for _, prefix := range []string{openShiftLoginPrefix, openShiftOAuthCallbackPrefix} {
		claimed := map[string]string{} // provider name -> route
		for _, name := range corpus {
			d := newDerivedRoutes()
			route, err := d.claim(prefix, name)
			if err != nil {
				continue
			}
			if !strings.HasPrefix(route, prefix+"/") {
				t.Errorf("%s: provider %q claimed route %q outside the prefix", prefix, name, route)
			}
			claimed[name] = route
		}
		for _, pair := range requiredDistinct {
			first, second := pair[0], pair[1]
			firstRoute, ok := claimed[first]
			if !ok {
				t.Errorf("%s: provider %q must claim a route, got rejected", prefix, first)
				continue
			}
			secondRoute, ok := claimed[second]
			if !ok {
				t.Errorf("%s: provider %q must claim a route, got rejected", prefix, second)
				continue
			}
			if firstRoute == secondRoute {
				t.Errorf("%s: providers %q and %q collapsed onto the same route %q", prefix, first, second, firstRoute)
			}
		}
		for _, name := range requiredRejected {
			d := newDerivedRoutes()
			if route, err := d.claim(prefix, name); err == nil {
				t.Errorf("%s: provider %q must reject, claimed %q instead", prefix, name, route)
			}
		}
		// the distinct pairs must coexist on one registry: both names claim
		// through the same derivedRoutes, a second genuinely distinct route
		// must not reject
		for _, pair := range requiredDistinct {
			d := newDerivedRoutes()
			if _, err := d.claim(prefix, pair[0]); err != nil {
				t.Errorf("%s: provider %q must claim a route on a shared registry, got %v", prefix, pair[0], err)
				continue
			}
			if _, err := d.claim(prefix, pair[1]); err != nil {
				t.Errorf("%s: providers %q and %q must coexist on one registry, %q rejected with %v", prefix, pair[0], pair[1], pair[1], err)
			}
		}
		// the colliding pairs join to the same cleaned path: the second
		// claim must reject on a shared registry whose first route is
		// already taken, or two providers would serve the same route
		for _, pair := range requiredColliding {
			d := newDerivedRoutes()
			if _, err := d.claim(prefix, pair[0]); err != nil {
				t.Errorf("%s: provider %q must claim a route on a shared registry, got %v", prefix, pair[0], err)
				continue
			}
			if route, err := d.claim(prefix, pair[1]); err == nil {
				t.Errorf("%s: provider %q must reject on a registry that already serves the route of %q, claimed %q instead", prefix, pair[1], pair[0], route)
			}
		}
	}
}
