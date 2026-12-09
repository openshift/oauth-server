package oauthserver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"sync"
	"time"

	"k8s.io/apiserver/pkg/server/dynamiccertificates"
)

// idpClientCABundle is the CA bundle advertised for client certificate
// authentication in the TLS handshake. It is process-lifetime: secure
// serving installs it once, before the TLS controller subscribes, and a
// configuration reload swaps its content with set. Replacing
// SecureServing.ClientCA at reload time instead would leave the running TLS
// controller subscribed to the previous provider, so the handshake would
// keep advertising the old CAs.
type idpClientCABundle struct {
	// inner is whatever secure serving had before the OAuth chain was
	// built. It may be nil.
	inner dynamiccertificates.CAContentProvider

	mu        sync.RWMutex
	content   []byte
	listeners []dynamiccertificates.Listener
}

var _ dynamiccertificates.CAContentProvider = &idpClientCABundle{}
var _ dynamiccertificates.ControllerRunner = &idpClientCABundle{}

func newIDPClientCABundle(inner dynamiccertificates.CAContentProvider) *idpClientCABundle {
	return &idpClientCABundle{inner: inner}
}

// set installs the IdP client CA bundle of the accepted generation. The
// content must already be valid PEM: candidate construction rejects invalid
// bundles before the generation is published.
func (b *idpClientCABundle) set(content []byte) {
	b.mu.Lock()
	b.content = content
	listeners := append([]dynamiccertificates.Listener(nil), b.listeners...)
	b.mu.Unlock()

	for _, listener := range listeners {
		listener.Enqueue()
	}
}

// tlsConvergenceTimeout bounds the wait for the secure-serving TLS
// controller to serve a newly installed bundle at the handshake. A var so
// tests can shorten it.
var tlsConvergenceTimeout = 10 * time.Second

// waitForHandshakeConvergence reports whether the TLS controller subscribed
// to this bundle serves the combined pool of the given IdP content and
// whatever secure serving already had. The controller processes
// the enqueue of set asynchronously, so a generation published right after
// a set can meet a handshake that still advertises the previous CAs: a
// client presenting the new IdP CA would fail the handshake while the new
// handler already expects it. The wait reads the same config the handshake
// reads, through GetConfigForClient. No subscribed controller means there
// is nothing to wait for.
func (b *idpClientCABundle) waitForHandshakeConvergence(content []byte) bool {
	b.mu.RLock()
	var controller *dynamiccertificates.DynamicServingCertificateController
	for _, listener := range b.listeners {
		if candidate, ok := listener.(*dynamiccertificates.DynamicServingCertificateController); ok {
			controller = candidate
		}
	}
	b.mu.RUnlock()
	if controller == nil {
		return true
	}

	deadline := time.Now().Add(tlsConvergenceTimeout)
	for {
		cfg, err := controller.GetConfigForClient(&tls.ClientHelloInfo{ServerName: "oauth-server-ca-convergence-probe"})
		if err == nil && b.servesCombinedClientCAs(cfg, content) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// servesCombinedClientCAs reports whether the TLS config's client CA pool
// holds exactly the certificates of the combined bundle, the inner
// provider's content joined with the IdP content. The comparison is on
// full certificate identities, order independent: a replaced CA can keep
// its subject while changing its key, and the served pool also carries
// the CA secure serving had before, which the IdP content alone never
// matches.
func (b *idpClientCABundle) servesCombinedClientCAs(cfg *tls.Config, content []byte) bool {
	combined := b.combinedCABundleContent(content)
	if len(combined) == 0 {
		// no combined bundle means no served pool: an empty pool holds no
		// certificate, which Equal reports without the deprecated Subjects
		return cfg.ClientCAs == nil || cfg.ClientCAs.Equal(x509.NewCertPool())
	}
	expected := x509.NewCertPool()
	if !expected.AppendCertsFromPEM(combined) {
		return false
	}
	return cfg.ClientCAs.Equal(expected)
}

func (b *idpClientCABundle) Name() string {
	name := "identity-provider-client-ca"
	if b.inner != nil && len(b.inner.Name()) > 0 {
		name = name + "," + b.inner.Name()
	}
	return name
}

func (b *idpClientCABundle) CurrentCABundleContent() []byte {
	b.mu.RLock()
	content := b.content
	b.mu.RUnlock()
	return b.combinedCABundleContent(content)
}

// currentIDPContent returns the IdP part installed for the serving
// generation, without the inner provider's content.
func (b *idpClientCABundle) currentIDPContent() []byte {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.content
}

// combinedCABundleContent joins the inner bundle with the given IdP
// bundle.
func (b *idpClientCABundle) combinedCABundleContent(content []byte) []byte {
	bundles := [][]byte{}
	if b.inner != nil {
		if inner := b.inner.CurrentCABundleContent(); len(inner) > 0 {
			bundles = append(bundles, []byte(strings.TrimSpace(string(inner))))
		}
	}
	if len(content) > 0 {
		bundles = append(bundles, []byte(strings.TrimSpace(string(content))))
	}
	return bytes.Join(bundles, []byte("\n"))
}

// VerifyOptions falls back to the inner provider when no IdP content is
// installed.
func (b *idpClientCABundle) VerifyOptions() (x509.VerifyOptions, bool) {
	content := b.CurrentCABundleContent()
	if len(content) == 0 {
		if b.inner != nil {
			return b.inner.VerifyOptions()
		}
		return x509.VerifyOptions{}, false
	}
	roots := x509.NewCertPool()
	if ok := roots.AppendCertsFromPEM(content); !ok {
		return x509.VerifyOptions{}, false
	}
	return x509.VerifyOptions{Roots: roots}, true
}

// AddListener subscribes the inner provider too, so a listener hears its
// changes as well.
func (b *idpClientCABundle) AddListener(listener dynamiccertificates.Listener) {
	if b.inner != nil {
		b.inner.AddListener(listener)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.listeners = append(b.listeners, listener)
}

// RunOnce runs the inner controller once, if any.
func (b *idpClientCABundle) RunOnce(ctx context.Context) error {
	if controller, ok := b.inner.(dynamiccertificates.ControllerRunner); ok {
		return controller.RunOnce(ctx)
	}
	return nil
}

// Run runs the inner controller, if any.
func (b *idpClientCABundle) Run(ctx context.Context, workers int) {
	if controller, ok := b.inner.(dynamiccertificates.ControllerRunner); ok {
		go controller.Run(ctx, workers)
	}
}
