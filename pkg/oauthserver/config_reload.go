package oauthserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/klog/v2"

	configv1 "github.com/openshift/api/config/v1"
	osinv1 "github.com/openshift/api/osin/v1"

	metrics "github.com/openshift/oauth-server/pkg/prometheus"
	"github.com/openshift/oauth-server/pkg/server/headers"
)

const proxyCAWatcherHookName = "openshift.io-StartProxyCAWatcher"

// serviceAccountNamespaceFile holds the pod namespace in an in-cluster run.
// A missing file means events are disabled, a local run has no namespace.
const serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"

// DecodeOsinServerConfig decodes a serialized OsinServerConfig. It is the
// single decode path shared by startup and reload, so both accept the same
// input.
func DecodeOsinServerConfig(data []byte) (*osinv1.OsinServerConfig, error) {
	obj, err := runtime.Decode(codecs.UniversalDecoder(osinv1.GroupVersion, configv1.GroupVersion), data)
	if err != nil {
		return nil, err
	}
	config, ok := obj.(*osinv1.OsinServerConfig)
	if !ok {
		return nil, fmt.Errorf("expected OsinServerConfig, got %T", obj)
	}
	return config, nil
}

// configReloader hot-reloads the oauthConfig section of the config file. The
// contract: changes inside oauthConfig are applied atomically by swapping the
// OAuth handler, a configuration that fails construction is rejected and the
// last valid one keeps serving, and a change outside oauthConfig is refused
// because the Deployment rollout owns it.
type configReloader struct {
	configPath   string
	deps         *OAuthProcessDependencies
	serverConfig *OAuthServerConfig

	// staticBaseline is the non-reloadable section captured at startup. The
	// reloader refuses any configuration that changes it.
	staticBaseline configv1.GenericAPIServerConfig

	current osinv1.OAuthConfig

	// currentSessionSecrets is the key material resolved for the serving
	// generation. The skip decision compares it: file content behind a path
	// is a resolved input, so a rotation at the same path is a change even
	// when oauthConfig stays equal.
	currentSessionSecrets [][]byte

	// runCtx is the process context received by Run. The reload-scoped
	// watcher context derives from it, so a server shutdown stops the
	// serving generation's watcher too.
	runCtx context.Context

	// eventNamespace is the pod namespace for outcome events. The empty
	// value disables them, a local run has no service account.
	eventNamespace string

	// watcherCtx scopes the config-lifetime CA watcher of the serving
	// generation. It is cancelled when a new generation replaces the watcher.
	watcherCtx    context.Context
	watcherCancel context.CancelFunc

	// overlapServedHook fires after the advertised bundle converged on the
	// old and the new CA set together, right before the publish. Tests pin
	// the handoff window with it.
	overlapServedHook func()
}

// NewConfigReloader builds the reloader for a running server. The initial
// configuration must be the one the server was started with, so the baseline
// and the current generation match what is being served.
func NewConfigReloader(configPath string, deps *OAuthProcessDependencies, serverConfig *OAuthServerConfig, initial *osinv1.OsinServerConfig) *configReloader {
	// the comparison baseline is the key material the serving store was
	// built from, not a fresh read of the file
	return &configReloader{
		configPath:            configPath,
		deps:                  deps,
		serverConfig:          serverConfig,
		staticBaseline:        initial.GenericAPIServerConfig,
		current:               initial.OAuthConfig,
		currentSessionSecrets: serverConfig.ExtraOAuthConfig.resolvedSessionSecrets,
		eventNamespace:        podNamespaceFromFile(),
	}
}

// podNamespaceFromFile reads the in-cluster pod namespace. It returns the
// empty string outside a cluster, which disables outcome events.
func podNamespaceFromFile() string {
	data, err := os.ReadFile(serviceAccountNamespaceFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// oauthConfigDigest identifies a configuration generation in logs and
// events. It hashes the JSON encoding of the oauthConfig section, which is
// deterministic for a given decoded value.
func oauthConfigDigest(config osinv1.OAuthConfig) string {
	data, err := json.Marshal(config)
	if err != nil {
		// unreachable for a plain struct: keep a distinguishable value
		return "marshal-error"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// recordEvent makes an operator-actionable reload outcome visible outside
// the process. A creation failure is logged and dropped: the outcome stays
// visible through the metric and the log line.
func (r *configReloader) recordEvent(eventType, reason, message string) {
	if r.eventNamespace == "" {
		return
	}
	now := metav1.Now()
	event := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{GenerateName: "oauth-server-", Namespace: r.eventNamespace},
		Source:         corev1.EventSource{Component: "oauth-server"},
		Type:           eventType,
		Reason:         reason,
		Message:        message,
		FirstTimestamp: now,
		LastTimestamp:  now,
		Count:          1,
	}
	if _, err := r.deps.KubeClient.CoreV1().Events(r.eventNamespace).Create(context.TODO(), event, metav1.CreateOptions{}); err != nil {
		klog.ErrorS(err, "failed to create oauthConfig reload event", "reason", reason)
	}
}

// Run watches the config file until ctx is done. The watch mirrors the
// DynamicFileCAContent pattern: watch the file, re-arm on Remove and Rename so
// the kubelet ConfigMap symlink swap is covered, and retry the whole watch on
// error.
func (r *configReloader) Run(ctx context.Context) {
	r.runCtx = ctx
	r.watcherCtx, r.watcherCancel = context.WithCancel(ctx)
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := r.watchConfigFile(ctx.Done()); err != nil {
			klog.ErrorS(err, "config file watch failed, will retry", "path", r.configPath)
		}
	}, time.Minute)
}

func (r *configReloader) watchConfigFile(stopCh <-chan struct{}) error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("error creating fsnotify watcher: %w", err)
	}
	// the Linux backend reads its events behind Close, so the close error
	// must be heard and not replace the error that caused the retry, the
	// retry decision stays with the returned one
	defer func() {
		if err := w.Close(); err != nil {
			klog.ErrorS(err, "failed to close the config file watch", "path", r.configPath)
		}
	}()

	if err := w.Add(r.configPath); err != nil {
		return fmt.Errorf("error adding watch for file %s: %w", r.configPath, err)
	}
	// check in case the file was updated before the watch started
	if err := r.reload(); err != nil {
		klog.ErrorS(err, "config reload failed", "path", r.configPath)
	}

	for {
		select {
		case e := <-w.Events:
			if err := r.handleWatchEvent(e, w); err != nil {
				return err
			}
		case err := <-w.Errors:
			return fmt.Errorf("received fsnotify error: %w", err)
		case <-stopCh:
			return nil
		}
	}
}

// handleWatchEvent reloads the configuration and restarts the watch on a
// Remove or Rename event, which is how the kubelet symlink swap presents.
func (r *configReloader) handleWatchEvent(e fsnotify.Event, w *fsnotify.Watcher) error {
	defer func() {
		if err := r.reload(); err != nil {
			klog.ErrorS(err, "config reload failed", "path", r.configPath)
		}
	}()
	if !e.Has(fsnotify.Remove) && !e.Has(fsnotify.Rename) {
		return nil
	}
	if err := w.Remove(r.configPath); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
		klog.InfoS("Failed to remove file watch, it may have been deleted", "file", r.configPath, "err", err)
	}
	if err := w.Add(r.configPath); err != nil {
		return fmt.Errorf("error adding watch for file %s: %w", r.configPath, err)
	}
	return nil
}

// sessionSecretsRotated reports whether the key material behind the
// session secrets file changed while oauthConfig stayed equal. An
// unreadable file counts as rotated: equality cannot be proven, so the
// reload proceeds and construction decides. A nil SessionConfig disables
// sessions and rotates nothing.
func (r *configReloader) sessionSecretsRotated(config osinv1.OAuthConfig) bool {
	if config.SessionConfig == nil || len(config.SessionConfig.SessionSecretsFile) == 0 {
		return false
	}
	secrets, err := sessionSecretsFor(r.deps, config.SessionConfig)
	if err != nil {
		return true
	}
	return !reflect.DeepEqual(secrets, r.currentSessionSecrets)
}

// reload applies one reload attempt. A rejected or skipped attempt returns nil
// and keeps the serving generation. A read or decode failure of the file
// itself returns an error, because the watcher must retry it.
func (r *configReloader) reload() error {
	data, err := os.ReadFile(r.configPath)
	if err != nil {
		metrics.RecordConfigReload(metrics.ConfigReloadReadErr)
		return err
	}
	newConfig, err := DecodeOsinServerConfig(data)
	if err != nil {
		metrics.RecordConfigReload(metrics.ConfigReloadReadErr)
		return err
	}

	if !reflect.DeepEqual(newConfig.GenericAPIServerConfig, r.staticBaseline) {
		metrics.RecordConfigReload(metrics.ConfigReloadRefused)
		servingDigest := oauthConfigDigest(r.current)
		klog.Warningf("ignoring configuration change outside oauthConfig in %s, it requires a Deployment rollout", r.configPath)
		r.recordEvent(corev1.EventTypeWarning, "OAuthConfigStaticChangeRefused",
			fmt.Sprintf("configuration change outside oauthConfig ignored, it requires a Deployment rollout; serving oauthConfig digest %s", servingDigest))
		return nil
	}

	if reflect.DeepEqual(newConfig.OAuthConfig, r.current) && !r.sessionSecretsRotated(newConfig.OAuthConfig) {
		metrics.RecordConfigReload(metrics.ConfigReloadSkipped)
		klog.V(4).InfoS("configuration unchanged, skipping reload", "path", r.configPath)
		return nil
	}

	newDigest := oauthConfigDigest(newConfig.OAuthConfig)
	extra, err := newExtraOAuthConfig(r.deps, newConfig.OAuthConfig)
	if err != nil {
		metrics.RecordConfigReload(metrics.ConfigReloadRejected)
		servingDigest := oauthConfigDigest(r.current)
		klog.Warningf("rejecting invalid oauthConfig in %s, keeping the last valid configuration: %v", r.configPath, err)
		r.recordEvent(corev1.EventTypeWarning, "OAuthConfigRejected",
			fmt.Sprintf("invalid oauthConfig rejected, keeping the last valid configuration: %v; serving oauthConfig digest %s", err, servingDigest))
		return nil
	}

	newServerConfig := &OAuthServerConfig{
		GenericConfig:    r.serverConfig.GenericConfig,
		ExtraOAuthConfig: *extra,
	}
	mux, err := newServerConfig.WithOAuth(r.serverConfig.startingHandler)
	if err != nil {
		metrics.RecordConfigReload(metrics.ConfigReloadRejected)
		servingDigest := oauthConfigDigest(r.current)
		klog.Warningf("rejecting oauthConfig in %s that fails handler construction, keeping the last valid configuration: %v", r.configPath, err)
		r.recordEvent(corev1.EventTypeWarning, "OAuthConfigRejected",
			fmt.Sprintf("oauthConfig that fails handler construction rejected, keeping the last valid configuration: %v; serving oauthConfig digest %s", err, servingDigest))
		return nil
	}

	// the swap point: past here the new generation is accepted. The old CA
	// watcher stops, the new one starts scoped to this generation, and the
	// handler publishes last so a watcher failure cannot desynchronize them.
	// runCtx is nil only when reload runs outside Run, in tests: the watcher
	// lifecycle then has no process context to derive from.
	if r.runCtx != nil {
		if r.watcherCancel != nil {
			r.watcherCancel()
		}
		r.watcherCtx, r.watcherCancel = context.WithCancel(r.runCtx)
		if hook, ok := extra.postStartHooks[proxyCAWatcherHookName]; ok {
			go func() {
				if err := hook(genericapiserver.PostStartHookContext{Context: r.watcherCtx}); err != nil {
					klog.ErrorS(err, "proxy CA watcher failed to start")
				}
			}()
		}
	}
	r.current = newConfig.OAuthConfig
	// the comparison basis of the next reload is the key material this
	// generation's store was built from, captured with the construction
	r.currentSessionSecrets = extra.resolvedSessionSecrets
	// the advertised IdP client CA bundle swaps with the generation: a
	// rejected candidate must leave the advertised CAs untouched. The mux
	// waits for the handshake to serve the new bundle, so a client
	// presenting the new IdP CA meets the new handler, not a handshake
	// still advertising the previous CAs.
	// the advertised IdP client CA bundle overlaps through the handoff: a
	// client picks its certificate from the advertised issuers, and while
	// the old handler still takes requests the list must carry its CA too.
	// The overlap reaches the handshake first, the publish swaps the
	// handler, the old CA leaves the list afterwards.
	newIDP := newServerConfig.idpClientCAContent
	overlapping := newIDP
	if oldIDP := r.serverConfig.idpClientCA.currentIDPContent(); len(oldIDP) > 0 && !bytes.Equal(oldIDP, newIDP) {
		overlapping = bytes.Join([][]byte{bytes.TrimSpace(oldIDP), bytes.TrimSpace(newIDP)}, []byte("\n"))
	}
	r.serverConfig.idpClientCA.set(overlapping)
	if !r.serverConfig.idpClientCA.waitForHandshakeConvergence(overlapping) {
		// serving must not stall on one slow convergence: the enqueue stays
		// queued and the controller converges on its own, the window the
		// wait closes reopens only until it does
		klog.ErrorS(nil, "secure serving did not converge on the overlapping client CA bundle in time, publishing the handler anyway", "timeout", tlsConvergenceTimeout)
	}
	if r.overlapServedHook != nil {
		r.overlapServedHook()
	}
	// the mux and its preserved header list publish as a single generation:
	// a request in flight keeps the list and the handler it entered with
	r.serverConfig.oauthHandler.publish(&generation{
		handler:          mux,
		preservedHeaders: headers.List(&newConfig.OAuthConfig),
	})
	// the old handler took its last request at the publish: the old CA
	// leaves the advertised list now, the controller drops it on its own
	// convergence and no client picks a certificate the verifier behind
	// the handshake no longer accepts
	r.serverConfig.idpClientCA.set(newIDP)

	metrics.RecordConfigReload(metrics.ConfigReloadApplied)
	klog.InfoS("oauthConfig reloaded", "path", r.configPath, "digest", newDigest)
	r.recordEvent(corev1.EventTypeNormal, "OAuthConfigReloaded",
		fmt.Sprintf("oauthConfig reloaded, new oauthConfig digest %s", newDigest))
	return nil
}
