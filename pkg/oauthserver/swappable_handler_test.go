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

func TestSwappableHandlerServesCurrentGenerationAfterPublish(t *testing.T) {
	first := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	second := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	close(second.release)

	h := newSwappableHandler(&generation{handler: first})

	rec1 := httptest.NewRecorder()
	go h.ServeHTTP(rec1, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-first.reached:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the first generation to serve")
	}

	h.publish(&generation{handler: second})

	rec2 := httptest.NewRecorder()
	go h.ServeHTTP(rec2, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-second.reached:
	case <-time.After(time.Second):
		t.Fatal("request after publish did not reach the second generation")
	}

	close(first.release)
}

func TestSwappableHandlerPublishDoesNotWaitForInFlightRequest(t *testing.T) {
	first := &blockingHandler{reached: make(chan struct{}), release: make(chan struct{})}
	h := newSwappableHandler(&generation{handler: first})

	rec1 := httptest.NewRecorder()
	go h.ServeHTTP(rec1, httptest.NewRequest("GET", "/login", nil))
	select {
	case <-first.reached:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for the first generation to serve")
	}

	published := make(chan struct{})
	go func() {
		h.publish(&generation{handler: http.NotFoundHandler()})
		close(published)
	}()

	select {
	case <-published:
	case <-time.After(time.Second):
		t.Fatal("publish blocked while a request was mid-serve on the old generation")
	}

	close(first.release)
}

// TestSwappableHandlerRequestKeepsGenerationAcrossPublish verifies the
// generation coherence invariant: a request that entered the chain before a
// publish keeps that generation's header list and handler, even when the
// publish happens between header capture and dispatch.
func TestSwappableHandlerRequestKeepsGenerationAcrossPublish(t *testing.T) {
	oldGenReached := make(chan string, 1)
	oldGen := &generation{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			oldGenReached <- r.Header.Get("X-Remote-User")
		}),
		preservedHeaders: []string{"X-Remote-User"},
	}
	newGenReached := make(chan string, 1)
	newGen := &generation{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			newGenReached <- r.Header.Get("X-Other-User")
		}),
		preservedHeaders: []string{"X-Other-User"},
	}
	h := newSwappableHandler(oldGen)

	// midChain stands between WithPreserve and dispatch: it deletes the
	// original headers as the kube chain does, and publishes the next
	// generation while the request is in flight
	midChain := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del("X-Remote-User")
		r.Header.Del("X-Other-User")
		h.publish(newGen)
		h.WithRestore(h).ServeHTTP(w, r)
	})

	req := httptest.NewRequest("GET", "/login", nil)
	req.Header.Set("X-Remote-User", "old-user")
	rec := httptest.NewRecorder()
	h.WithPreserve(midChain).ServeHTTP(rec, req)

	select {
	case user := <-oldGenReached:
		if user != "old-user" {
			t.Fatalf("request dispatched to the old generation lost its header, got %q", user)
		}
	case <-newGenReached:
		t.Fatal("request captured before the publish dispatched to the new generation")
	default:
		t.Fatal("request reached neither generation")
	}
	select {
	case <-newGenReached:
		t.Fatal("old-generation request must not leak into the new generation")
	default:
	}
}
