package oauthserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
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

	// runCtx is the process context received by Run. The generation-scoped
	// CA watcher contexts derive from it, so a server shutdown stops the
	// serving generation's watcher too. It is nil when reload runs outside
	// Run, in tests: derived contexts fall back to context.Background and
	// the watcher swap is skipped.
	runCtx context.Context

	// watchedSecretsPath is the session secrets file the fsnotify watcher
	// currently watches, the empty string when none. A watch restart
	// resets it, so a non-empty value is this watcher's registration.
	// The mutex makes the registration readable from outside the watcher
	// goroutine, which the tests use to wait before rotating the file.
	watchedSecretsMu   sync.RWMutex
	watchedSecretsPath string

	// pendingSecretsPath is the session secrets file of the last rejected
	// candidate that the serving watch does not already cover, guarded by
	// watchedSecretsMu. It stays watched while the candidate is pending, so
	// repairing the file alone re-attempts the candidate without an event
	// on the config file. The empty string means no candidate is pending.
	pendingSecretsPath string

	// registeredPendingPath is the pending file the fsnotify watcher
	// actually registered, guarded by watchedSecretsMu. It differs from
	// pendingSecretsPath between the record of the candidate and the
	// registration the watcher performs, the window the registration
	// recheck covers.
	registeredPendingPath string

	// eventNamespace is the pod namespace for outcome events. The empty
	// value disables them, a local run has no service account.
	eventNamespace string

	// podName is the reporting pod, the involved object of outcome events.
	// In a pod the hostname is the pod name.
	podName string

	// overlapServedHook fires after the advertised bundle converged on the
	// old and the new CA set together, right before the publish. Tests pin
	// the handoff window with it.
	overlapServedHook func()

	// caWatchers owns the proxy CA watcher lifecycle across generations.
	caWatchers *proxyCAWatchers

	// initialWatcherHook is the proxy CA watcher of the startup generation;
	// Run starts it so the watcher has a single owner from the beginning.
	initialWatcherHook genericapiserver.PostStartHookFunc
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
		caWatchers:            &proxyCAWatchers{},
		initialWatcherHook:    serverConfig.ExtraOAuthConfig.proxyCAWatcherHook,
		eventNamespace:        podNamespaceFromFile(),
		podName:               podNameFromHostname(),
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

// podNameFromHostname returns the pod name: in a pod the hostname is the
// pod name.
func podNameFromHostname() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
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

// eventCreationTimeout bounds one event creation, so a slow API call
// cannot stall the watcher goroutine and delay later reloads. The outcome
// stays visible through the metric and the log line when the event is
// dropped on expiry.
const eventCreationTimeout = 10 * time.Second

// recordEvent makes an operator-actionable reload outcome visible outside
// the process. A creation failure is logged and dropped: the outcome stays
// visible through the metric and the log line.
func (r *configReloader) recordEvent(eventType, reason, message string) {
	// outcome events are best-effort: the empty namespace and the missing
	// client both mean the process has no event sink, and a reload decision
	// must never depend on one
	if r.eventNamespace == "" || r.deps.KubeClient == nil {
		return
	}
	now := metav1.Now()
	event := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{GenerateName: "oauth-server-", Namespace: r.eventNamespace},
		Source:     corev1.EventSource{Component: "oauth-server"},
		// Kubernetes rejects a namespaced event whose involved object carries
		// no complete reference: point it at the reporting pod
		InvolvedObject: corev1.ObjectReference{
			Kind:       "Pod",
			APIVersion: "v1",
			Namespace:  r.eventNamespace,
			Name:       r.podName,
		},
		Type:           eventType,
		Reason:         reason,
		Message:        message,
		FirstTimestamp: now,
		LastTimestamp:  now,
		Count:          1,
	}
	// runCtx is nil only outside Run, in tests
	ctx := r.runCtx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, eventCreationTimeout)
	defer cancel()
	if _, err := r.deps.KubeClient.CoreV1().Events(r.eventNamespace).Create(ctx, event, metav1.CreateOptions{}); err != nil {
		klog.ErrorS(err, "failed to create oauthConfig reload event", "reason", reason)
	}
}

// currentWatchedSecretsPath returns the session secrets file this
// watcher has registered, the empty string when it watches none.
func (r *configReloader) currentWatchedSecretsPath() string {
	r.watchedSecretsMu.RLock()
	defer r.watchedSecretsMu.RUnlock()
	return r.watchedSecretsPath
}

func (r *configReloader) setWatchedSecretsPath(path string) {
	r.watchedSecretsMu.Lock()
	defer r.watchedSecretsMu.Unlock()
	r.watchedSecretsPath = path
}

// currentPendingSecretsPath returns the session secrets file of the
// pending rejected candidate, the empty string when none is pending.
func (r *configReloader) currentPendingSecretsPath() string {
	r.watchedSecretsMu.RLock()
	defer r.watchedSecretsMu.RUnlock()
	return r.pendingSecretsPath
}

func (r *configReloader) setPendingSecretsPath(path string) {
	r.watchedSecretsMu.Lock()
	defer r.watchedSecretsMu.Unlock()
	r.pendingSecretsPath = path
}

func (r *configReloader) currentRegisteredPendingPath() string {
	r.watchedSecretsMu.RLock()
	defer r.watchedSecretsMu.RUnlock()
	return r.registeredPendingPath
}

func (r *configReloader) setRegisteredPendingPath(path string) {
	r.watchedSecretsMu.Lock()
	defer r.watchedSecretsMu.Unlock()
	r.registeredPendingPath = path
}

// setPendingCandidateSecrets records the secrets file a rejected candidate
// references beyond the serving one, or clears the pending path: a path the
// serving watch already covers needs no second watch, and a candidate that
// references none leaves nothing to watch.
func (r *configReloader) setPendingCandidateSecrets(candidate osinv1.OAuthConfig) {
	pending := ""
	if candidate.SessionConfig != nil && len(candidate.SessionConfig.SessionSecretsFile) > 0 {
		pending = filepath.Clean(candidate.SessionConfig.SessionSecretsFile)
	}
	if serving := r.sessionSecretsPath(); serving != "" && pending == filepath.Clean(serving) {
		pending = ""
	}
	r.setPendingSecretsPath(pending)
}

// Run watches the config file until ctx is done. The watch mirrors the
// DynamicFileCAContent pattern: watch the file, re-arm on Remove and Rename so
// the kubelet ConfigMap symlink swap is covered, and retry the whole watch on
// error.
func (r *configReloader) Run(ctx context.Context) {
	r.runCtx = ctx
	// the startup generation's watcher starts here, with the same owner
	// that later reloads will swap it through
	if r.initialWatcherHook != nil {
		r.caWatchers.swap(r.initialWatcherHook, ctx)
	}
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
	// the tracked path describes this watcher: a retry of the Run loop
	// builds a fresh one, which watches nothing yet
	r.setWatchedSecretsPath("")
	r.setRegisteredPendingPath("")

	if err := w.Add(r.configPath); err != nil {
		return fmt.Errorf("error adding watch for file %s: %w", r.configPath, err)
	}
	// check in case the file was updated before the watch started: a read
	// or decode failure must reach the retry loop, or a file that becomes
	// readable without a new event would leave the old config serving
	// indefinitely
	klog.InfoS("loading initial oauth configuration", "path", r.configPath)
	if err := r.reload(); err != nil {
		return fmt.Errorf("initial config reload failed: %w", err)
	}
	if err := r.syncSessionSecretsWatch(w); err != nil {
		return err
	}

	for {
		select {
		case e := <-w.Events:
			// an event on the secrets file alone carries no configuration
			// change: the rotation check inside reload decides apply or skip.
			// fsnotify reports the cleaned name, so the config path compares
			// cleaned too when the two files are one
			path := r.configPath
			if watched := r.currentWatchedSecretsPath(); e.Name == watched && e.Name != filepath.Clean(r.configPath) {
				path = watched
			}
			if err := r.handleWatchEvent(e, w, path); err != nil {
				return err
			}
			// an applied reload may point the serving generation at a
			// different secrets file
			if err := r.syncSessionSecretsWatch(w); err != nil {
				return err
			}
		case err := <-w.Errors:
			return fmt.Errorf("received fsnotify error: %w", err)
		case <-stopCh:
			return nil
		}
	}
}

// sessionSecretsPath returns the session secrets file of the serving
// generation, or the empty string when sessions carry no file.
func (r *configReloader) sessionSecretsPath() string {
	if r.current.SessionConfig == nil {
		return ""
	}
	return r.current.SessionConfig.SessionSecretsFile
}

// syncSessionSecretsWatch points the watcher at the serving generation's
// session secrets file and keeps the pending candidate's file watched. A
// failure to add a path reaches the retry loop: the file may not exist
// yet.
func (r *configReloader) syncSessionSecretsWatch(w *fsnotify.Watcher) error {
	if err := r.syncServingSecretsWatch(w); err != nil {
		return err
	}
	return r.syncPendingSecretsWatch(w)
}

// syncServingSecretsWatch points the watcher at the serving generation's
// session secrets file, so a rotation of that file alone reaches reload
// without an event on the config file. A failure to add the new path
// reaches the retry loop: the file may not exist yet.
func (r *configReloader) syncServingSecretsWatch(w *fsnotify.Watcher) error {
	desired := r.sessionSecretsPath()
	// fsnotify registers and reports the cleaned path: the tracked name
	// must be that one, or an event for a configured path with redundant
	// segments matches nothing and the re-arm never happens. Reads keep
	// the configured path.
	normalized := ""
	if desired != "" {
		normalized = filepath.Clean(desired)
	}
	if normalized != r.currentWatchedSecretsPath() {
		if previous := r.currentWatchedSecretsPath(); previous != "" {
			if err := w.Remove(previous); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
				klog.InfoS("Failed to remove session secrets file watch, it may have been deleted", "file", previous, "err", err)
			}
		}
		if normalized != "" {
			if err := w.Add(normalized); err != nil {
				return fmt.Errorf("error adding watch for session secrets file %s: %w", desired, err)
			}
		}
		r.setWatchedSecretsPath(normalized)
		if normalized != "" {
			// a rotation between the read inside reload and the watch
			// registration produced no event: re-check the material the serving
			// store was built from, so the change reaches the reload path anyway
			if r.sessionSecretsRotated(r.current) {
				klog.InfoS("session secrets rotation detected after watch registration, reloading", "file", desired)
				if err := r.reload(); err != nil {
					return fmt.Errorf("session secrets rotation after watch registration: %w", err)
				}
			}
		}
	}
	return nil
}

// syncPendingSecretsWatch owns the watch of the pending candidate's
// session secrets file. A registration the owner cannot perform reaches
// the retry loop, and a registration that succeeds re-checks the
// candidate: its file can have been repaired in the window between the
// rejection and the registration, and no event covers that window.
func (r *configReloader) syncPendingSecretsWatch(w *fsnotify.Watcher) error {
	watchedServing := r.currentWatchedSecretsPath()
	switch pending := r.currentPendingSecretsPath(); {
	case pending == "":
		// no candidate is pending: its registration must go too, unless the
		// serving watch took the path over
		switch registered := r.currentRegisteredPendingPath(); {
		case registered == "", registered == watchedServing:
			r.setRegisteredPendingPath("")
		default:
			if err := w.Remove(registered); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
				klog.InfoS("Failed to remove the dropped pending watch, it may have been deleted", "file", registered, "err", err)
			}
			r.setRegisteredPendingPath("")
		}
	case pending == watchedServing:
		// the pending file became the serving one: its registration belongs
		// to the serving watch now
		r.setRegisteredPendingPath("")
	default:
		// ownership first: a registered path the serving watch took over is
		// no longer ours to remove, a superseded one stops being watched
		if registered := r.currentRegisteredPendingPath(); registered == watchedServing {
			r.setRegisteredPendingPath("")
		} else if registered != "" && registered != pending {
			if err := w.Remove(registered); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
				klog.InfoS("Failed to remove the superseded pending watch, it may have been deleted", "file", registered, "err", err)
			}
			r.setRegisteredPendingPath("")
		}
		if r.currentRegisteredPendingPath() == pending {
			return nil
		}
		if err := w.Add(pending); err != nil {
			// a pending file the watcher cannot register now must not become
			// invisible to recovery: the error reaches the retry loop, which
			// rebuilds the watch and re-attempts the registration and the
			// candidate together
			return fmt.Errorf("error adding watch for pending session secrets file %s: %w", pending, err)
		}
		r.setRegisteredPendingPath(pending)
		// the repair can land between the rejection that recorded the
		// pending file and this registration, and no event covers the
		// window: re-check the candidate now that its file is observable
		if err := r.reload(); err != nil {
			return fmt.Errorf("pending candidate recheck after watch registration: %w", err)
		}
		// an applied candidate moves the serving watch too; sync it before
		// returning, so no rotation window stays open
		if err := r.syncServingSecretsWatch(w); err != nil {
			return err
		}
	}
	return nil
}

// transientCandidateError reports whether a candidate rejection may
// resolve without a new event on the config file: a referenced file that
// does not exist yet may appear, and a timed-out bootstrap check may
// succeed once the Kubernetes API answers again. Only a rejection no
// retry can fix is final.
func transientCandidateError(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, errBootstrapCheckTimedOut) || errors.Is(err, errBootstrapCheckFailed)
}

// handleWatchEvent reloads the configuration and restarts the watch on a
// Remove or Rename event, which is how the kubelet symlink swap presents.
// The watch is re-armed before reloading so events during the reload are
// not lost, and a reload failure is returned: the retry loop must re-read
// a file that may become readable without a new event.
func (r *configReloader) handleWatchEvent(e fsnotify.Event, w *fsnotify.Watcher, path string) error {
	klog.InfoS("oauth configuration change detected", "event", e.Op.String(), "file", e.Name)
	klog.V(4).InfoS("handling watch event", "event", e.String(), "reloadPath", path, "watchedSecretsPath", r.currentWatchedSecretsPath())
	if e.Has(fsnotify.Remove) || e.Has(fsnotify.Rename) {
		if err := w.Remove(path); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
			klog.InfoS("Failed to remove file watch, it may have been deleted", "file", path, "err", err)
		}
		if err := w.Add(path); err != nil {
			return fmt.Errorf("error adding watch for file %s: %w", path, err)
		}
	}
	return r.reload()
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
	newDigest := oauthConfigDigest(newConfig.OAuthConfig)
	klog.V(4).InfoS("reload candidate decoded", "path", r.configPath, "bytes", len(data), "candidateDigest", newDigest, "servingDigest", oauthConfigDigest(r.current))

	if !reflect.DeepEqual(newConfig.GenericAPIServerConfig, r.staticBaseline) {
		metrics.RecordConfigReload(metrics.ConfigReloadRefused)
		servingDigest := oauthConfigDigest(r.current)
		klog.Warningf("ignoring configuration change outside oauthConfig in %s, it requires a Deployment rollout", r.configPath)
		r.recordEvent(corev1.EventTypeWarning, "OAuthConfigStaticChangeRefused",
			fmt.Sprintf("configuration change outside oauthConfig ignored, it requires a Deployment rollout; serving oauthConfig digest %s", servingDigest))
		// the refused candidate stays pending: its oauthConfig section may
		// become applicable once the static section rolls back
		r.setPendingCandidateSecrets(newConfig.OAuthConfig)
		return nil
	}

	if reflect.DeepEqual(newConfig.OAuthConfig, r.current) && !r.sessionSecretsRotated(newConfig.OAuthConfig) {
		metrics.RecordConfigReload(metrics.ConfigReloadSkipped)
		klog.V(4).InfoS("configuration unchanged, skipping reload", "path", r.configPath, "candidateDigest", newDigest)
		// the file matches the serving generation: no candidate is pending
		r.setPendingSecretsPath("")
		return nil
	}

	extra, err := newExtraOAuthConfig(r.deps, newConfig.OAuthConfig)
	if err != nil {
		r.setPendingCandidateSecrets(newConfig.OAuthConfig)
		if transientCandidateError(err) {
			// a rejection whose cause may resolve without a new event on the
			// config file reaches the retry loop, or the old configuration
			// serves indefinitely. No event: the retry outcome reports itself.
			metrics.RecordConfigReload(metrics.ConfigReloadReadErr)
			return fmt.Errorf("transient candidate construction failure, will retry: %w", err)
		}
		metrics.RecordConfigReload(metrics.ConfigReloadRejected)
		klog.Warningf("rejecting invalid oauthConfig in %s, keeping the last valid configuration: %v", r.configPath, err)
		servingDigest := oauthConfigDigest(r.current)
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
		// the candidate's CA watcher was constructed and must not outlive
		// the rejection: run its hook against a cancelled context so the
		// vendor controller shuts its queue down
		if extra.proxyCAWatcherHook != nil {
			r.caWatchers.discard(extra.proxyCAWatcherHook)
		}
		r.setPendingCandidateSecrets(newConfig.OAuthConfig)
		if transientCandidateError(err) {
			// same transient class as construction: return the error so the
			// watcher retry loop re-attempts
			metrics.RecordConfigReload(metrics.ConfigReloadReadErr)
			return fmt.Errorf("transient candidate construction failure, will retry: %w", err)
		}
		metrics.RecordConfigReload(metrics.ConfigReloadRejected)
		klog.Warningf("rejecting oauthConfig in %s that fails handler construction, keeping the last valid configuration: %v", r.configPath, err)
		servingDigest := oauthConfigDigest(r.current)
		r.recordEvent(corev1.EventTypeWarning, "OAuthConfigRejected",
			fmt.Sprintf("oauthConfig that fails handler construction rejected, keeping the last valid configuration: %v; serving oauthConfig digest %s", err, servingDigest))
		return nil
	}

	// the swap point: past here the new generation is accepted. The CA
	// watcher swaps with it: the previous one stops and a generation with
	// no proxy CA leaves none running.
	if r.runCtx != nil {
		if extra.proxyCAWatcherHook != nil {
			r.caWatchers.swap(extra.proxyCAWatcherHook, r.runCtx)
		} else {
			r.caWatchers.stop()
		}
	}
	r.current = newConfig.OAuthConfig
	// the comparison basis of the next reload is the key material this
	// generation's store was built from, captured with the construction
	r.currentSessionSecrets = extra.resolvedSessionSecrets
	// the candidate is serving: nothing is pending anymore
	r.setPendingSecretsPath("")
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
	// a request in flight keeps the list and the handler it entered with.
	// The list comes from the constructed copy, whose provider objects are
	// filled in; the decoded configuration stays pristine for comparisons.
	r.serverConfig.oauthHandler.publish(&generation{
		handler:          mux,
		preservedHeaders: headers.List(&extra.Options),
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
