package oauthserver

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/client-go/util/cert"
	"k8s.io/klog/v2"
)

// dynamicCAContent is a CAContentProvider built from already-validated
// PEM content. The vendor file constructor starts its workqueue before
// reading the file, so an error after construction loses the only
// reference to the queue: construction here performs no file access at
// all, and re-reads happen only in Run, which a rejected candidate never
// reaches.
type dynamicCAContent struct {
	name     string
	filename string

	mu        sync.RWMutex
	content   []byte
	listeners []dynamiccertificates.Listener
}

var _ dynamiccertificates.CAContentProvider = &dynamicCAContent{}
var _ dynamiccertificates.Notifier = &dynamicCAContent{}

// newDynamicCAContent stores the validated content of filename. The
// caller has read the file and parsed the bundle; nothing here touches
// the filesystem.
func newDynamicCAContent(purpose, filename string, content []byte) *dynamicCAContent {
	return &dynamicCAContent{
		name:     fmt.Sprintf("%s::%s", purpose, filename),
		filename: filename,
		content:  content,
	}
}

func (c *dynamicCAContent) Name() string { return c.name }

// CurrentCABundleContent returns the last valid content read.
func (c *dynamicCAContent) CurrentCABundleContent() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.content
}

func (c *dynamicCAContent) VerifyOptions() (x509.VerifyOptions, bool) {
	content := c.CurrentCABundleContent()
	if len(content) == 0 {
		return x509.VerifyOptions{}, false
	}
	roots, err := cert.NewPoolFromBytes(content)
	if err != nil {
		return x509.VerifyOptions{}, false
	}
	return x509.VerifyOptions{Roots: roots}, true
}

func (c *dynamicCAContent) AddListener(listener dynamiccertificates.Listener) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listeners = append(c.listeners, listener)
}

// Run watches the file and applies valid changes until ctx is done. A
// watch failure reaches the retry loop, so a transient error does not
// freeze the content for the rest of the generation.
func (c *dynamicCAContent) Run(ctx context.Context) {
	wait.UntilWithContext(ctx, func(ctx context.Context) {
		if err := c.watchOnce(ctx); err != nil {
			klog.ErrorS(err, "proxy CA watch failed, will retry", "file", c.filename)
		}
	}, time.Minute)
}

func (c *dynamicCAContent) watchOnce(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return nil
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("error creating fsnotify watcher: %w", err)
	}
	// the Linux backend reads its events behind Close, so the close error
	// must be heard and not replace the error that caused the retry, the
	// retry decision stays with the returned one
	defer func() {
		if err := w.Close(); err != nil {
			klog.ErrorS(err, "failed to close the proxy CA watch", "file", c.filename)
		}
	}()
	if err := w.Add(c.filename); err != nil {
		return fmt.Errorf("error adding watch for file %s: %w", c.filename, err)
	}
	// the file may hold a change that landed before this registration: no
	// event covers that window, so every registration catches up with a
	// read of its own
	c.reload(ctx)
	for {
		select {
		case e := <-w.Events:
			// the kubelet ConfigMap symlink swap presents as Remove or
			// Rename: re-arm the watch before applying the change
			if e.Has(fsnotify.Remove) || e.Has(fsnotify.Rename) {
				if err := w.Remove(c.filename); err != nil && !errors.Is(err, fsnotify.ErrNonExistentWatch) {
					klog.InfoS("Failed to remove proxy CA watch, it may have been deleted", "file", c.filename, "err", err)
				}
				if err := w.Add(c.filename); err != nil {
					return fmt.Errorf("error re-adding watch for file %s: %w", c.filename, err)
				}
			}
			c.reload(ctx)
		case err := <-w.Errors:
			return fmt.Errorf("received fsnotify error: %w", err)
		case <-ctx.Done():
			return nil
		}
	}
}

// reload reads the file and applies it when it holds a valid, changed
// bundle, retrying a read the file fails transiently: the failure may be
// the mid-rotation state of an atomic replacement, and no later event is
// guaranteed to carry the change. The last valid content stays serving
// throughout. An unparseable file also keeps the last valid content
// serving, and only the next event decides whether it was repaired.
func (c *dynamicCAContent) reload(ctx context.Context) {
	if err := c.reloadOnce(); err != nil {
		klog.V(2).InfoS("Failed to read proxy CA, will retry", "file", c.filename, "err", err)
		// the failure may be the mid-rotation state of an atomic replacement,
		// and no later event is guaranteed to carry the change. Check for
		// cancellation before each retry: a retiring generation must not read
		// and install new content after its context is done.
		err := wait.PollUntilContextCancel(ctx, proxyCAReadRetryInterval, true, func(ctx context.Context) (bool, error) {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			return c.reloadOnce() == nil, nil
		})
		// the context end is the expected way out, every other stop is news
		if err != nil && !errors.Is(err, context.Canceled) {
			klog.ErrorS(err, "proxy CA read retry stopped", "file", c.filename)
		}
	}
}

// proxyCAReadRetryInterval spaces the retries of a transiently failing
// proxy CA read.
const proxyCAReadRetryInterval = 100 * time.Millisecond

// reloadOnce reads the file and applies it when it holds a valid, changed
// bundle. A read failure is returned, a parse failure is not: only the
// read may clear without a new event on the file.
func (c *dynamicCAContent) reloadOnce() error {
	data, err := os.ReadFile(c.filename)
	if err != nil {
		return err
	}
	if _, err := cert.NewPoolFromBytes(data); err != nil {
		klog.ErrorS(err, "Proxy CA file no longer parses, keeping the last valid content", "file", c.filename)
		return nil
	}
	c.mu.Lock()
	changed := !bytes.Equal(c.content, data)
	c.content = data
	listeners := append([]dynamiccertificates.Listener(nil), c.listeners...)
	c.mu.Unlock()
	if changed {
		for _, listener := range listeners {
			listener.Enqueue()
		}
	}
	return nil
}
