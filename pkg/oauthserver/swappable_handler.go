package oauthserver

import (
	"net/http"
	"sync"
)

// swappableHandler delegates every request to the current handler
// generation. ServeHTTP holds the read lock only while it reads the pointer,
// so a slow handler never blocks a swap, and in-flight requests finish on the
// generation they started on.
type swappableHandler struct {
	mu      sync.RWMutex
	handler http.Handler
}

func (h *swappableHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h.mu.RLock()
	handler := h.handler
	h.mu.RUnlock()
	handler.ServeHTTP(w, req)
}

// swap installs the next handler generation. It does not wait for
// in-flight requests: they hold no read lock while their handler runs, so
// they finish on the old generation.
func (h *swappableHandler) swap(handler http.Handler) {
	h.mu.Lock()
	h.handler = handler
	h.mu.Unlock()
}
