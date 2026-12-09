package oauthserver

import (
	"context"
	"sync"

	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/klog/v2"
)

// proxyCAWatchers owns the lifecycle of the proxy CA file watcher across
// generations. The reloader is the single owner from startup: each swap
// stops the previous watcher and starts the hook on a context local to its
// generation, passed to the goroutine as a parameter so no shared field is
// read concurrently.
type proxyCAWatchers struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

// swap stops the previous watcher and starts hook scoped to a context
// derived from parent.
func (o *proxyCAWatchers) swap(hook genericapiserver.PostStartHookFunc, parent context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cancel != nil {
		o.cancel()
	}
	ctx, cancel := context.WithCancel(parent)
	o.cancel = cancel
	go func(ctx context.Context) {
		if err := hook(genericapiserver.PostStartHookContext{Context: ctx}); err != nil {
			klog.ErrorS(err, "proxy CA watcher failed to start")
		}
	}(ctx)
}

// stop halts the current watcher, for a generation with no proxy CA.
func (o *proxyCAWatchers) stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cancel != nil {
		o.cancel()
		o.cancel = nil
	}
}

// discard stops the watcher of a rejected candidate. Running the hook
// against an already-cancelled context makes its watch loop exit before
// registering anything, so a candidate that never reaches the publish
// point leaves no watcher behind.
func (o *proxyCAWatchers) discard(hook genericapiserver.PostStartHookFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	go func() {
		if err := hook(genericapiserver.PostStartHookContext{Context: ctx}); err != nil {
			klog.ErrorS(err, "proxy CA watcher failed to start")
		}
	}()
}
