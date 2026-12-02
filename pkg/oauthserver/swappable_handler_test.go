package oauthserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// blockingHandler signals that a request reached it, then blocks until
// release is closed.
type blockingHandler struct {
	reached chan struct{}
	release chan struct{}
}

func (h *blockingHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	h.reached <- struct{}{}
	<-h.release
	w.WriteHeader(http.StatusOK)
}

func TestSwappableHandlerServesCurrentGenerationAfterSwap(t *testing.T) {
	first := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	second := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	close(second.release)

	h := &swappableHandler{handler: first}

	rec1 := httptest.NewRecorder()
	go h.ServeHTTP(rec1, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-first.reached:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the first generation to serve")
	}

	h.swap(second)

	rec2 := httptest.NewRecorder()
	go h.ServeHTTP(rec2, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-second.reached:
	case <-time.After(time.Second):
		t.Fatal("request after swap did not reach the second generation")
	}

	close(first.release)
}

func TestSwappableHandlerSwapDoesNotWaitForInFlightRequest(t *testing.T) {
	first := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	h := &swappableHandler{handler: first}

	rec1 := httptest.NewRecorder()
	go h.ServeHTTP(rec1, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-first.reached:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the first generation to serve")
	}

	swapped := make(chan struct{})
	go func() {
		h.swap(http.NotFoundHandler())
		close(swapped)
	}()

	select {
	case <-swapped:
	case <-time.After(time.Second):
		t.Fatal("swap blocked while a request was mid-serve on the old generation")
	}

	close(first.release)
}
