package oauthserver

import (
	"context"
	"net/http"
	"sync/atomic"

	"github.com/openshift/oauth-server/pkg/server/headers"
)

// generation bundles everything a request must take from one configuration
// generation: the OAuth mux and the preserved header list. Publishing them
// as a single immutable value keeps preservation, restore and dispatch
// coherent across a reload.
type generation struct {
	handler          http.Handler
	preservedHeaders []string
}

type generationContextKey struct{}

// swappableHandler delegates every request to the generation it entered on.
// WithPreserve captures the current generation and records it on the
// request, so an in-flight request never mixes the header list of one
// generation with the handler of another.
type swappableHandler struct {
	current atomic.Pointer[generation]
}

func newSwappableHandler(g *generation) *swappableHandler {
	h := &swappableHandler{}
	h.current.Store(g)
	return h
}

// publish installs the next generation. It does not wait for in-flight
// requests: they keep the generation captured at entry.
func (h *swappableHandler) publish(g *generation) {
	h.current.Store(g)
}

// ServeHTTP dispatches on the generation recorded at entry. A request that
// reaches the dispatch without passing through WithPreserve falls back to
// the current generation.
func (h *swappableHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	g := requestGeneration(req)
	if g == nil {
		g = h.current.Load()
	}
	g.handler.ServeHTTP(w, req)
}

func requestGeneration(r *http.Request) *generation {
	g, _ := r.Context().Value(generationContextKey{}).(*generation)
	return g
}

// WithPreserve captures the generation's preserved header values before the
// kube chain deletes them and records the generation on the request.
func (h *swappableHandler) WithPreserve(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g := h.current.Load()
		headers.Preserve(r, g.preservedHeaders)
		ctx := context.WithValue(r.Context(), generationContextKey{}, g)
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithRestore adds the captured generation's header values back after the
// kube chain deleted them.
func (h *swappableHandler) WithRestore(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g := requestGeneration(r); g != nil {
			headers.Restore(r, g.preservedHeaders)
		}
		handler.ServeHTTP(w, r)
	})
}
