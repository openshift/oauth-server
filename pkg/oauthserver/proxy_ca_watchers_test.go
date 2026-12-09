package oauthserver

import (
	"context"
	"testing"
	"time"

	genericapiserver "k8s.io/apiserver/pkg/server"
)

// recordingWatcherHook records its context lifecycle: started when the hook
// runs, stopped when its context is done.
type recordingWatcherHook struct {
	started chan struct{}
	stopped chan struct{}
}

func newRecordingWatcherHook() *recordingWatcherHook {
	return &recordingWatcherHook{
		started: make(chan struct{}),
		stopped: make(chan struct{}),
	}
}

func (h *recordingWatcherHook) hook(ctx genericapiserver.PostStartHookContext) error {
	close(h.started)
	<-ctx.Done()
	close(h.stopped)
	return nil
}

func waitForSignal(t *testing.T, ch chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestProxyCAWatchersSwapStopsPreviousWatcher verifies that starting the
// watcher of a new generation stops the previous one.
func TestProxyCAWatchersSwapStopsPreviousWatcher(t *testing.T) {
	first := newRecordingWatcherHook()
	second := newRecordingWatcherHook()
	watchers := &proxyCAWatchers{}

	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	watchers.swap(first.hook, parent)
	waitForSignal(t, first.started, "the first watcher to start")

	watchers.swap(second.hook, parent)
	waitForSignal(t, first.stopped, "the first watcher to stop after the swap")
	waitForSignal(t, second.started, "the second watcher to start")
}

// TestProxyCAWatchersStopHaltsWatcher verifies that a generation without a
// proxy CA leaves no watcher running.
func TestProxyCAWatchersStopHaltsWatcher(t *testing.T) {
	hook := newRecordingWatcherHook()
	watchers := &proxyCAWatchers{}

	parent, cancelParent := context.WithCancel(context.Background())
	defer cancelParent()

	watchers.swap(hook.hook, parent)
	waitForSignal(t, hook.started, "the watcher to start")

	watchers.stop()
	waitForSignal(t, hook.stopped, "the watcher to stop")
}

// TestConfigReloaderRunStartsInitialProxyCAWatcher verifies that Run starts
// the watcher of the startup generation, so the watcher has a single owner
// from the beginning.
func TestConfigReloaderRunStartsInitialProxyCAWatcher(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	hook := newRecordingWatcherHook()
	serverConfig.ExtraOAuthConfig.proxyCAWatcherHook = hook.hook
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	ctx, cancel := context.WithCancel(context.Background())
	// the deferred cancel covers a failed startup assertion, the explicit
	// one orders the shutdown before the stop assertion. Cancelling twice
	// is safe.
	defer cancel()
	go reloader.Run(ctx)
	waitForSignal(t, hook.started, "the initial watcher to start with Run")
	cancel()
	waitForSignal(t, hook.stopped, "the initial watcher to stop at shutdown")
}

// TestConfigReloaderStopsWatcherWhenProxyCARemoved verifies that a reload
// removing the proxy CA stops the serving generation's watcher.
func TestConfigReloaderStopsWatcherWhenProxyCARemoved(t *testing.T) {
	initial := newReloadTestConfig(denyAllProvider("first"))
	serverConfig := newReloadTestServer(t, initial)
	hook := newRecordingWatcherHook()
	serverConfig.ExtraOAuthConfig.proxyCAWatcherHook = hook.hook
	reloader, _ := newReloadTestReloader(t, serverConfig, initial)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go reloader.Run(ctx)
	waitForSignal(t, hook.started, "the initial watcher to start with Run")

	// the candidate carries no proxy CA: the watcher must stop at the swap
	updated := newReloadTestConfig(denyAllProvider("first"), denyAllProvider("second"))
	writeReloadTestConfig(t, reloader.configPath, updated)
	waitForSignal(t, hook.stopped, "the watcher to stop when the proxy CA is removed")
}
