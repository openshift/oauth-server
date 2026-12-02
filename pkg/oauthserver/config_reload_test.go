package oauthserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakekube "k8s.io/client-go/kubernetes/fake"
	"k8s.io/component-base/metrics/legacyregistry"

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
	store := session.NewStore("ssn", false, []byte("test-auth-secret"), []byte("test-enc-secret"))
	return session.NewAuthenticator(store, 10*time.Minute)
}

// newReloadTestServer builds a server config whose mux serves the initial
// generation through the swappable handler, the same wiring
// buildHandlerChainForOAuth performs.
func newReloadTestServer(t *testing.T, initial *osinv1.OsinServerConfig) *OAuthServerConfig {
	t.Helper()
	client := &oauthv1.OAuthClient{
		ObjectMeta: metav1.ObjectMeta{Name: reloadTestClientName},
		Secret:     "mysecret",
		RedirectURIs: []string{
			"https://www.example.com/callback",
		},
	}
	deps := &OAuthProcessDependencies{
		KubeClient:              fakekube.NewSimpleClientset(),
		OAuthClientClient:       fakeoauthclient.NewSimpleClientset(client).OauthV1().OAuthClients(),
		BootstrapUserDataGetter: disabledBootstrapUser{},
		GroupInformer:           userinformer.NewSharedInformerFactory(fakeuserclient.NewSimpleClientset(), 30*time.Second).User().V1().Groups(),
	}
	serverConfig := &OAuthServerConfig{
		ExtraOAuthConfig: ExtraOAuthConfig{
			Process:     deps,
			Options:     initial.OAuthConfig,
			SessionAuth: newTestSessionAuth(),
		},
	}
	mux, err := serverConfig.WithOAuth(http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.startingHandler = http.NotFoundHandler()
	serverConfig.oauthHandler = &swappableHandler{handler: mux}
	serverConfig.preservedHeaders = headers.NewPreservedHeaders(initial.OAuthConfig)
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
	serverConfig.oauthHandler.swap(sentinel)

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

func TestConfigReloaderPreservesSessionStore(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	sessionAuth := serverConfig.ExtraOAuthConfig.SessionAuth
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	if err := reloader.reload(); err != nil {
		t.Fatal(err)
	}

	if reloader.currentSessionAuth != sessionAuth {
		t.Fatal("an unchanged SessionConfig must keep the previous session store")
	}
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

	// the observable is the middleware roundtrip on the shared holder: the
	// header of the reloaded request-header IdP must survive the chain, where
	// the deleter stands in for the kube chain that strips it
	deleter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Remote-User")
		serverConfig.preservedHeaders.WithRestore(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := r.Header["X-Remote-User"]; ok {
					w.WriteHeader(http.StatusOK)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}),
		).ServeHTTP(w, r)
	})
	handler := serverConfig.preservedHeaders.WithPreserve(deleter)
	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Remote-User", "remote-user")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatal("a reloaded request-header IdP header must survive the chain")
	}
}
