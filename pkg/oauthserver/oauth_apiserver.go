package oauthserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/yaml"
	genericapiserver "k8s.io/apiserver/pkg/server"
	kclientset "k8s.io/client-go/kubernetes"
	authenticationv1client "k8s.io/client-go/kubernetes/typed/authentication/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	kcoreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/cert"
	"k8s.io/klog/v2"

	oauthapi "github.com/openshift/api/oauth/v1"
	osinv1 "github.com/openshift/api/osin/v1"
	oauthclient "github.com/openshift/client-go/oauth/clientset/versioned/typed/oauth/v1"
	routeclient "github.com/openshift/client-go/route/clientset/versioned/typed/route/v1"
	userclient "github.com/openshift/client-go/user/clientset/versioned"
	userclientv1 "github.com/openshift/client-go/user/clientset/versioned/typed/user/v1"
	userinformer "github.com/openshift/client-go/user/informers/externalversions"
	userinformerv1 "github.com/openshift/client-go/user/informers/externalversions/user/v1"
	userlisterv1 "github.com/openshift/client-go/user/listers/user/v1"
	bootstrap "github.com/openshift/library-go/pkg/authentication/bootstrapauthenticator"
	oauthserviceaccountclient "github.com/openshift/library-go/pkg/oauth/oauthserviceaccountclient"
	"github.com/openshift/library-go/pkg/oauth/usercache"
	"github.com/openshift/oauth-server/pkg/config"
	"github.com/openshift/oauth-server/pkg/server/crypto"
	"github.com/openshift/oauth-server/pkg/server/headers"
	"github.com/openshift/oauth-server/pkg/server/session"
	"github.com/openshift/oauth-server/pkg/userregistry/identitymapper"
)

var (
	scheme = runtime.NewScheme()
	codecs = serializer.NewCodecFactory(scheme)
)

func init() {
	utilruntime.Must(osinv1.Install(scheme))
}

// TODO we need to switch the oauth server to an external type, but that can be done after we get our externally facing flag values fixed
// TODO remaining bits involve the session file, LDAP util code, validation, ...
func NewOAuthServerConfig(oauthConfig osinv1.OAuthConfig, userClientConfig *rest.Config, genericConfig *genericapiserver.RecommendedConfig) (*OAuthServerConfig, error) {
	// this leaves the embedded OAuth server code path alone
	if genericConfig == nil {
		genericConfig = genericapiserver.NewRecommendedConfig(codecs)
	}

	genericConfig.LoopbackClientConfig = userClientConfig

	deps, err := NewOAuthProcessDependencies(userClientConfig)
	if err != nil {
		return nil, err
	}

	extra, err := newExtraOAuthConfig(deps, oauthConfig)
	if err != nil {
		return nil, err
	}

	ret := &OAuthServerConfig{
		GenericConfig:    genericConfig,
		ExtraOAuthConfig: *extra,
	}

	genericConfig.BuildHandlerChainFunc = ret.buildHandlerChainForOAuth

	return ret, nil
}

// NewOAuthProcessDependencies builds the state that lives for the lifetime of
// the process and must survive an oauthConfig reload: the API clients, the
// shared user-group informer, and the bootstrap user data getter. Create it
// once and share it with every configuration generation.
func NewOAuthProcessDependencies(userClientConfig *rest.Config) (*OAuthProcessDependencies, error) {
	userClient, err := userclient.NewForConfig(userClientConfig)
	if err != nil {
		return nil, err
	}
	oauthClient, err := oauthclient.NewForConfig(userClientConfig)
	if err != nil {
		return nil, err
	}
	eventsClient, err := corev1.NewForConfig(userClientConfig)
	if err != nil {
		return nil, err
	}
	routeClient, err := routeclient.NewForConfig(userClientConfig)
	if err != nil {
		return nil, err
	}
	kubeClient, err := kclientset.NewForConfig(userClientConfig)
	if err != nil {
		return nil, err
	}

	// the vendored getter issues its Kubernetes request on context.TODO, so
	// the request itself carries no deadline: the wait bound alone leaves
	// one goroutine and one request behind every hung API. A dedicated
	// client with an enforced timeout bounds the request itself.
	bootstrapClientConfig := *userClientConfig
	bootstrapClientConfig.Timeout = bootstrapRequestTimeout
	bootstrapKubeClient, err := kclientset.NewForConfig(&bootstrapClientConfig)
	if err != nil {
		return nil, err
	}
	bootstrapUserDataGetter := bootstrap.NewBootstrapUserDataGetter(bootstrapKubeClient.CoreV1(), bootstrapKubeClient.CoreV1())

	userInformer := userinformer.NewSharedInformerFactory(userClient, time.Second*30)
	if err := userInformer.User().V1().Groups().Informer().AddIndexers(cache.Indexers{
		usercache.ByUserIndexName: usercache.ByUserIndexKeys,
	}); err != nil {
		return nil, err
	}

	return &OAuthProcessDependencies{
		KubeClient:                     kubeClient,
		EventsClient:                   eventsClient.Events(""),
		RouteClient:                    routeClient,
		UserClient:                     userClient.UserV1().Users(),
		GroupClient:                    userClient.UserV1().Groups(),
		GroupLister:                    userInformer.User().V1().Groups().Lister(),
		GroupInformer:                  userInformer.User().V1().Groups(),
		IdentityClient:                 userClient.UserV1().Identities(),
		UserIdentityMappingClient:      userClient.UserV1().UserIdentityMappings(),
		OAuthAccessTokenClient:         oauthClient.OAuthAccessTokens(),
		OAuthAuthorizeTokenClient:      oauthClient.OAuthAuthorizeTokens(),
		OAuthClientClient:              oauthClient.OAuthClients(),
		OAuthClientAuthorizationClient: oauthClient.OAuthClientAuthorizations(),
		BootstrapUserDataGetter:        bootstrapUserDataGetter,
		TokenReviewClient:              kubeClient.AuthenticationV1().TokenReviews(),
		SessionSecrets:                 newSessionSecrets(),
		ServiceAccountClientGetters:    NewServiceAccountClientGetters(kubeClient.CoreV1(), eventsClient.Events(""), routeClient, oauthClient.OAuthClients()),

		postStartHooks: map[string]genericapiserver.PostStartHookFunc{
			"openshift.io-StartUserInformer": func(ctx genericapiserver.PostStartHookContext) error {
				go userInformer.Start(ctx.Done())
				return nil
			},
		},
	}, nil
}

// newExtraOAuthConfig builds the config-lifetime half of the server state
// from a decoded oauthConfig on top of shared process dependencies. It is the
// re-entry point of a reload: every error here must reject the new
// configuration, not the process.
func newExtraOAuthConfig(deps *OAuthProcessDependencies, oauthConfig osinv1.OAuthConfig) (*ExtraOAuthConfig, error) {
	// build on a copy of the provider list: the reloader keeps the decoded
	// configuration for equality checks, and filling in Provider.Object here
	// must not leak into it and turn the next identical read into a change
	oauthConfig.IdentityProviders = append([]osinv1.IdentityProvider(nil), oauthConfig.IdentityProviders...)

	// TODO: there is probably some better way to do this
	decoder := codecs.UniversalDecoder(osinv1.GroupVersion)
	for i, idp := range oauthConfig.IdentityProviders {
		if idp.Provider.Object != nil {
			// depending on how you get here, the IDP objects may or may not be filled out
			break
		}
		idpObject, err := runtime.Decode(decoder, idp.Provider.Raw)
		if err != nil {
			return nil, err
		}
		oauthConfig.IdentityProviders[i].Provider.Object = idpObject
	}

	var sessionAuth session.SessionAuthenticator
	var resolvedSessionSecrets [][]byte
	if oauthConfig.SessionConfig != nil {
		// TODO we really need to enforce HTTPS always
		secure := isHTTPS(oauthConfig.MasterPublicURL)
		secrets, err := sessionSecretsFor(deps, oauthConfig.SessionConfig)
		if err != nil {
			return nil, err
		}
		resolvedSessionSecrets = secrets
		auth, err := buildSessionAuth(secure, oauthConfig.SessionConfig, secrets, deps.BootstrapUserDataGetter)
		if err != nil {
			return nil, err
		}
		sessionAuth = auth

		// session capability is the only thing required to enable the bootstrap IDP
		// we dynamically enable or disable its UI based on the backing secret
		// this must be the first IDP to make sure that it can handle basic auth challenges first
		// this mostly avoids weird cases with the allow all IDP
		if enabled, err := bootstrapUserEnabled(deps.BootstrapUserDataGetter); err != nil {
			return nil, err
		} else if enabled {
			oauthConfig.IdentityProviders = append(
				[]osinv1.IdentityProvider{
					{
						Name: bootstrap.BootstrapUser, // will never conflict with other IDPs due to the :
						// don't set it up as challenger if RequestHeaders IdP already is set that way
						// this would set challenging headers and break RequestHeaders IdP
						UseAsChallenger: !isRequestHeaderSetAsChallenger(oauthConfig.IdentityProviders),
						UseAsLogin:      true,
						MappingMethod:   string(identitymapper.MappingMethodClaim), // irrelevant, but needs to be valid
						Provider: runtime.RawExtension{
							Object: &config.BootstrapIdentityProvider{},
						},
					},
				},
				oauthConfig.IdentityProviders...,
			)
		}
	}

	if len(oauthConfig.IdentityProviders) == 0 {
		oauthConfig.IdentityProviders = []osinv1.IdentityProvider{
			{
				Name:            "defaultDenyAll",
				UseAsChallenger: true,
				UseAsLogin:      true,
				MappingMethod:   string(identitymapper.MappingMethodClaim),
				Provider: runtime.RawExtension{
					Object: &osinv1.DenyAllPasswordIdentityProvider{},
				},
			},
		}
	}

	transport, err := configureTransport(oauthConfig.ProxyTrustedCA)
	if err != nil {
		return nil, err
	}

	extra := &ExtraOAuthConfig{
		Process:     deps,
		Options:     oauthConfig,
		SessionAuth: sessionAuth,

		resolvedSessionSecrets: resolvedSessionSecrets,

		proxyCAWatcherHook:   transport.watcherHook,
		transportBuilderFunc: transport.builderFunc,
	}

	return extra, nil
}

func buildSessionAuth(secure bool, config *osinv1.SessionConfig, secrets [][]byte, getter bootstrap.BootstrapUserDataGetter) (session.SessionAuthenticator, error) {
	sessionStore := session.NewStore(config.SessionName, secure, secrets...)
	sessionAuthenticator := session.NewAuthenticator(sessionStore, time.Duration(config.SessionMaxAgeSeconds)*time.Second)
	return session.NewBootstrapAuthenticator(sessionAuthenticator, getter, sessionStore), nil
}

// bootstrapRequestTimeout bounds one bootstrap lookup request at the
// client level, so a request the API never answers still ends. It matches
// the wait bound of the check: a request that outlives it surfaces as a
// failed lookup, which the retry classification already treats as
// transient.
const bootstrapRequestTimeout = 10 * time.Second

// bootstrapCheckTimeout bounds the bootstrap user check of a candidate.
// The vendored getter issues its Kubernetes request on context.TODO, so
// this wrapper is the only deadline the call has: without it one blocked
// request stalls the watcher goroutine and delays every later reload. A
// timeout rejects the candidate, so the serving generation keeps deciding.
// A var so tests can shorten it.
var bootstrapCheckTimeout = 10 * time.Second

// errBootstrapCheckTimedOut marks a rejection whose cause may resolve
// without a new filesystem event: the Kubernetes API the check consults
// may come back, so the watcher retry loop must re-attempt the candidate.
var errBootstrapCheckTimedOut = errors.New("bootstrap user check timed out")

// errBootstrapCheckFailed marks a rejection whose cause is the bootstrap
// lookup itself rather than the configuration: a failed or slow Kubernetes
// API may recover without a new event on the config file, so the retry
// loop must re-attempt the candidate. Configuration errors detected
// elsewhere stay on the rejection path.
var errBootstrapCheckFailed = errors.New("bootstrap user check failed")

// bootstrapUserEnabled reports whether the bootstrap user is enabled,
// bounded by bootstrapCheckTimeout.
func bootstrapUserEnabled(getter bootstrap.BootstrapUserDataGetter) (bool, error) {
	type result struct {
		enabled bool
		err     error
	}
	results := make(chan result, 1)
	go func() {
		enabled, err := getter.IsEnabled()
		results <- result{enabled, err}
	}()
	select {
	case r := <-results:
		if r.err != nil {
			// preserve the source error beside the sentinel, so both the
			// retry classification and the caller's diagnostics see it
			return false, fmt.Errorf("%w: %w", errBootstrapCheckFailed, r.err)
		}
		return r.enabled, nil
	case <-time.After(bootstrapCheckTimeout):
		return false, fmt.Errorf("%w after %s", errBootstrapCheckTimedOut, bootstrapCheckTimeout)
	}
}

// sessionSecretsFor resolves the session key material for a candidate:
// the content of the configured file, or the process-lifetime random
// secrets when no file is set. A nil config means sessions are disabled,
// which resolves to the process secrets so the skip comparison stays
// consistent on both sides. The store is stateless beyond keys and
// options, so sessions survive a reload exactly when this returns the same
// material: a rotated file applies immediately and an unrelated change
// never rotates generated keys.
func sessionSecretsFor(deps *OAuthProcessDependencies, config *osinv1.SessionConfig) ([][]byte, error) {
	if config == nil || len(config.SessionSecretsFile) == 0 {
		return deps.SessionSecrets, nil
	}
	return getSessionSecrets(config.SessionSecretsFile)
}

// newSessionSecrets generates the random signing and encryption secrets
// used when no session secrets file is configured. They are generated once
// per process so a configuration change never rotates them by accident.
func newSessionSecrets() [][]byte {
	const (
		sha256KeyLenBits = sha256.BlockSize * 8 // max key size with HMAC SHA256
		aes256KeyLenBits = 256                  // max key size with AES (AES-256)
	)
	return [][]byte{crypto.RandomBits(sha256KeyLenBits), crypto.RandomBits(aes256KeyLenBits)}
}

func getSessionSecrets(filename string) ([][]byte, error) {
	if len(filename) == 0 {
		return nil, fmt.Errorf("no sessionSecretsFile configured")
	}
	// Build secrets list
	var secrets [][]byte

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	jsonData, err := yaml.ToJSON(data)
	if err != nil {
		// probably just json already
		jsonData = data
	}
	sessionSecrets := &osinv1.SessionSecrets{}
	if err := json.NewDecoder(bytes.NewBuffer(jsonData)).Decode(sessionSecrets); err != nil {
		return nil, fmt.Errorf("error reading sessionSecretsFile %s: %v", filename, err)
	}

	if len(sessionSecrets.Secrets) == 0 {
		return nil, fmt.Errorf("sessionSecretsFile %s contained no secrets", filename)
	}

	for i, s := range sessionSecrets.Secrets {
		unusable := ""
		if len(s.Authentication) == 0 {
			unusable = "an empty authentication key"
		} else if l := len(s.Encryption); l != 16 && l != 24 && l != 32 {
			unusable = fmt.Sprintf("an encryption key of %d bytes, must be 16, 24, or 32", l)
		}
		if unusable == "" {
			secrets = append(secrets, []byte(s.Authentication))
			secrets = append(secrets, []byte(s.Encryption))
			continue
		}
		// the primary pair signs every new cookie, so an unusable one breaks
		// every login while the candidate is already serving. A fallback
		// pair only decodes the cookies it signed, and the store treats a
		// decoding failure as a reauthentication, so the server served such
		// files before the reload path: warn and skip, stay strict on the
		// primary.
		if i == 0 {
			return nil, fmt.Errorf("sessionSecretsFile %s secret %d has %s", filename, i, unusable)
		}
		klog.Warningf("ignoring unusable session secret %d in sessionSecretsFile %s: %s", i, filename, unusable)
	}

	return secrets, nil
}

// isHTTPS returns true if the given URL is a valid https URL
func isHTTPS(u string) bool {
	parsedURL, err := url.Parse(u)
	return err == nil && parsedURL.Scheme == "https"
}

func isRequestHeaderSetAsChallenger(providers []osinv1.IdentityProvider) bool {
	for _, p := range providers {
		if _, isRequestHeader := p.Provider.Object.(*osinv1.RequestHeaderIdentityProvider); isRequestHeader && p.UseAsChallenger {
			return true
		}
	}
	return false
}

// OAuthProcessDependencies holds state that lives for the lifetime of the
// process and must survive an oauthConfig reload. A configuration rebuild
// reuses it as-is: rebuilding any field here would drop the shared informer
// cache or duplicate API clients.
type OAuthProcessDependencies struct {
	// KubeClient is kubeclient with enough permission for the auth API
	KubeClient kclientset.Interface

	// EventsClient is for creating user events
	EventsClient corev1.EventInterface

	// RouteClient provides a client for OpenShift routes API.
	RouteClient routeclient.RouteV1Interface

	UserClient                userclientv1.UserInterface
	GroupClient               userclientv1.GroupInterface
	GroupLister               userlisterv1.GroupLister
	IdentityClient            userclientv1.IdentityInterface
	UserIdentityMappingClient userclientv1.UserIdentityMappingInterface

	GroupInformer userinformerv1.GroupInformer

	OAuthAccessTokenClient         oauthclient.OAuthAccessTokenInterface
	OAuthAuthorizeTokenClient      oauthclient.OAuthAuthorizeTokenInterface
	OAuthClientClient              oauthclient.OAuthClientInterface
	OAuthClientAuthorizationClient oauthclient.OAuthClientAuthorizationInterface

	BootstrapUserDataGetter bootstrap.BootstrapUserDataGetter
	TokenReviewClient       authenticationv1client.TokenReviewInterface

	// SessionSecrets holds the random session key material for the no-file
	// case, generated once per process so a configuration change never
	// rotates it by accident.
	SessionSecrets [][]byte

	// serviceAccountClientGetters holds one OAuth client getter per grant
	// method, the empty unset value included. The vendored constructor
	// starts an event broadcaster with no shutdown handle, so the getters
	// are created eagerly, once per process: every generation reuses the one
	// matching its configured method.
	ServiceAccountClientGetters map[oauthapi.GrantHandlerType]oauthserviceaccountclient.OAuthClientGetter

	// postStartHooks holds the hooks run when the server starts. The user
	// informer is one.
	postStartHooks map[string]genericapiserver.PostStartHookFunc
}

// NewServiceAccountClientGetters eagerly builds one getter per grant
// method. The vendored constructor starts an event broadcaster with no
// shutdown handle, so building them once per process bounds the broadcaster
// goroutines instead of leaking a set per rebuilt generation.
func NewServiceAccountClientGetters(
	coreClient kcoreclient.CoreV1Interface,
	eventClient corev1.EventInterface,
	routeClient routeclient.RouteV1Interface,
	oauthClients oauthclient.OAuthClientInterface,
) map[oauthapi.GrantHandlerType]oauthserviceaccountclient.OAuthClientGetter {
	// the empty method is the unset default and keeps its legacy pass-through
	methods := []oauthapi.GrantHandlerType{"", oauthapi.GrantHandlerAuto, oauthapi.GrantHandlerPrompt, oauthapi.GrantHandlerDeny}
	getters := map[oauthapi.GrantHandlerType]oauthserviceaccountclient.OAuthClientGetter{}
	for _, method := range methods {
		getters[method] = oauthserviceaccountclient.NewServiceAccountOAuthClientGetter(
			coreClient, coreClient, eventClient, routeClient, oauthClients, method)
	}
	return getters
}

// serviceAccountClientGetter returns the process-lifetime getter for the
// configured grant method, or an error for a method outside the known set.
func (d *OAuthProcessDependencies) ServiceAccountClientGetter(method oauthapi.GrantHandlerType) (oauthserviceaccountclient.OAuthClientGetter, error) {
	getter, ok := d.ServiceAccountClientGetters[method]
	if !ok {
		return nil, fmt.Errorf("no service account grant handler found that matches %q", method)
	}
	return getter, nil
}

// ExtraOAuthConfig holds the config-lifetime half of the server state. Every
// field is rebuilt from a decoded oauthConfig when the configuration reloads,
// so no field here may own process-lifetime state.
type ExtraOAuthConfig struct {
	// Process holds the shared process dependencies. It is never rebuilt by a
	// configuration reload.
	Process *OAuthProcessDependencies

	Options osinv1.OAuthConfig

	SessionAuth session.SessionAuthenticator

	// proxyCAWatcherHook runs the proxy CA file watcher of this generation,
	// nil when no proxy CA is configured. The reloader owns its lifecycle:
	// it starts the initial one in Run and swaps it at each reload.
	proxyCAWatcherHook genericapiserver.PostStartHookFunc

	// transportBuilderFunc creates an http.RoundTripper for outbound IdP requests.
	// When a proxy CA is configured, it produces dynamicCARoundTrippers that share
	// a single file watcher; otherwise it produces static transports.
	transportBuilderFunc func(ca, certFile, keyFile string) (http.RoundTripper, error)

	// resolvedSessionSecrets is the key material this candidate's session
	// store was built from, the same read that built the store. The
	// reloader compares it, so the comparison basis is always the keys the
	// serving generation consumes, never a later re-read that can diverge.
	// It is nil when the candidate carries no session config.
	resolvedSessionSecrets [][]byte
}

// transportSetup is the output of configureTransport: the transport builder
// plus, when a proxy CA is configured, the post-start hook that runs its file
// watcher. The hook is nil when no proxy CA is set; the caller owns the map
// it is registered into.
type transportSetup struct {
	builderFunc func(ca, certFile, keyFile string) (http.RoundTripper, error)
	watcherHook genericapiserver.PostStartHookFunc
}

func configureTransport(proxyCAFile string) (transportSetup, error) {
	if len(proxyCAFile) == 0 {
		return transportSetup{builderFunc: newStaticRoundTripper}, nil
	}

	// validate before constructing: the vendor constructor starts its
	// workqueue goroutine before reading the file, and an error after that
	// loses the only reference to the queue, leaking the goroutine on
	// every retry of a missing or invalid file
	pem, err := os.ReadFile(proxyCAFile)
	if err != nil {
		return transportSetup{}, fmt.Errorf("error reading proxy CA from %q: %w", proxyCAFile, err)
	}
	// the same parser the vendor loader applies, so a bundle accepted here
	// also passes the verification that follows
	if _, err := cert.NewPoolFromBytes(pem); err != nil {
		return transportSetup{}, fmt.Errorf("error parsing proxy CA from %q: %w", proxyCAFile, err)
	}

	// built from the validated content, not re-read from the file: the
	// vendor file constructor starts its workqueue before reading, and a
	// failure after that loses the only reference to the queue
	proxyCAContent := newDynamicCAContent("proxy-ca", proxyCAFile, pem)

	return transportSetup{
		builderFunc: func(ca, certFile, keyFile string) (http.RoundTripper, error) {
			return newDynamicCARoundTripper(proxyCAContent, ca, certFile, keyFile)
		},
		watcherHook: func(ctx genericapiserver.PostStartHookContext) error {
			go proxyCAContent.Run(ctx)
			return nil
		},
	}, nil
}

type OAuthServerConfig struct {
	GenericConfig    *genericapiserver.RecommendedConfig
	ExtraOAuthConfig ExtraOAuthConfig

	// oauthHandler holds the swappable OAuth generation: the mux and its
	// preserved header list publish together. It is set by
	// buildHandlerChainForOAuth and survives a configuration reload, because
	// the surrounding handler chain is process-lifetime.
	oauthHandler *swappableHandler

	// idpClientCA is the mutable CA bundle installed in secure serving. It
	// is set by buildHandlerChainForOAuth and survives a configuration
	// reload: the reloader swaps its content at the publish point.
	idpClientCA *idpClientCABundle

	// idpClientCAContent is the IdP client CA bundle of the candidate
	// configuration. WithOAuth collects it during construction; the
	// publisher installs it in idpClientCA only when the generation is
	// accepted.
	idpClientCAContent []byte

	// startingHandler is the handler the generic API server passes to the
	// OAuth chain. A reload rebuilds the OAuth mux around it.
	startingHandler http.Handler
}

// OAuthServer serves non-API endpoints for openshift.
type OAuthServer struct {
	GenericAPIServer *genericapiserver.GenericAPIServer

	PublicURL url.URL
}

type completedOAuthConfig struct {
	GenericConfig    genericapiserver.CompletedConfig
	ExtraOAuthConfig *ExtraOAuthConfig
}

type CompletedOAuthConfig struct {
	// Embed a private pointer that cannot be instantiated outside of this package.
	*completedOAuthConfig
}

// Complete fills in any fields not set that are required to have valid data. It's mutating the receiver.
func (c *OAuthServerConfig) Complete() completedOAuthConfig {
	cfg := completedOAuthConfig{
		c.GenericConfig.Complete(),
		&c.ExtraOAuthConfig,
	}

	return cfg
}

// this server is odd.  It doesn't delegate.  We mostly leave it alone, so I don't plan to make it look "normal".  We'll
// model it as a separate API server to reason about its handling chain, but otherwise, just let it be
func (c completedOAuthConfig) New(delegationTarget genericapiserver.DelegationTarget) (*OAuthServer, error) {
	genericServer, err := c.GenericConfig.New("openshift-oauth", delegationTarget)
	if err != nil {
		return nil, err
	}

	s := &OAuthServer{
		GenericAPIServer: genericServer,
	}

	for hookname, hook := range c.ExtraOAuthConfig.Process.postStartHooks {
		if err := s.GenericAPIServer.AddPostStartHook(hookname, hook); err != nil {
			return nil, err
		}
	}

	return s, nil
}

func (c *OAuthServerConfig) buildHandlerChainForOAuth(startingHandler http.Handler, genericConfig *genericapiserver.Config) http.Handler {
	// add OAuth handlers on top of the generic API server handlers
	oauthHandler, err := c.WithOAuth(startingHandler)
	if err != nil {
		// the existing errors all cause the OAuth server to die anyway
		panic(err)
	}

	// the OAuth endpoints and their preserved header list are config-lifetime:
	// the holder publishes both as one generation and a reload swaps that
	// without rebuilding the surrounding chain
	c.startingHandler = startingHandler
	c.oauthHandler = newSwappableHandler(&generation{
		handler:          oauthHandler,
		preservedHeaders: headers.List(&c.ExtraOAuthConfig.Options),
	})

	// the IdP client CA bundle is installed once, before the TLS controller
	// subscribes: a reload then swaps its content instead of the provider,
	// which the running controller would never see
	c.idpClientCA = newIDPClientCABundle(c.GenericConfig.SecureServing.ClientCA)
	c.idpClientCA.set(c.idpClientCAContent)
	c.GenericConfig.SecureServing.ClientCA = c.idpClientCA

	handler := http.Handler(c.oauthHandler)

	// restore the Authorization and any extra provider headers
	handler = c.oauthHandler.WithRestore(handler)

	// this is the normal kube handler chain
	handler = genericapiserver.DefaultBuildHandlerChain(handler, genericConfig)

	// store a copy of the Authorization and any extra provider headers for later use
	handler = c.oauthHandler.WithPreserve(handler)

	// protected endpoints should not be cached
	handler = headers.WithStandardHeaders(handler)

	return handler
}
