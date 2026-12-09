package oauthserver

import (
	"strings"
	"testing"

	"k8s.io/apiserver/pkg/server/dynamiccertificates"
)

type recordingListener struct {
	enqueued chan struct{}
}

func (l *recordingListener) Enqueue() {
	l.enqueued <- struct{}{}
}

func TestIDPClientCABundleSetNotifiesListeners(t *testing.T) {
	listener := &recordingListener{enqueued: make(chan struct{}, 1)}
	bundle := newIDPClientCABundle(nil)
	bundle.AddListener(listener)

	bundle.set([]byte("ca"))

	select {
	case <-listener.enqueued:
	default:
		t.Fatal("set must notify registered listeners")
	}
}

func TestIDPClientCABundleSetReplacesContent(t *testing.T) {
	bundle := newIDPClientCABundle(nil)
	bundle.set([]byte("first"))
	bundle.set([]byte("second"))

	if got := string(bundle.CurrentCABundleContent()); got != "second" {
		t.Fatalf("set must replace the previous content, got %q", got)
	}
}

func TestIDPClientCABundleJoinsInnerContent(t *testing.T) {
	innerCAPEM, _, _ := generateCA(t)
	inner, err := dynamiccertificates.NewStaticCAContent("inner", innerCAPEM)
	if err != nil {
		t.Fatal(err)
	}
	bundle := newIDPClientCABundle(inner)
	bundle.set([]byte("idp"))

	content := string(bundle.CurrentCABundleContent())
	if !strings.Contains(content, "idp") {
		t.Fatalf("advertised bundle must carry the IdP content, got %q", content)
	}
	if !strings.Contains(content, "BEGIN CERTIFICATE") {
		t.Fatalf("advertised bundle must carry the inner content, got %q", content)
	}
}
