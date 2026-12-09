package oauthserver

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDynamicCARoundTripper_CombinedCAs verifies that a transport with both
// IdP CA and proxy CA can connect to servers signed by either CA.
func TestDynamicCARoundTripper_CombinedCAs(t *testing.T) {
	// IdP CA and its server
	idpCAPEM, idpCACert, idpCAKey := generateCA(t)
	idpServerCert := generateServerCert(t, idpCACert, idpCAKey)
	idpServer := startTLSServer(t, idpServerCert)

	// Proxy CA and its server
	proxyCAPEM, proxyCACert, proxyCAKey := generateCA(t)
	proxyServerCert := generateServerCert(t, proxyCACert, proxyCAKey)
	proxyServer := startTLSServer(t, proxyServerCert)

	dir := t.TempDir()
	idpCAFile := filepath.Join(dir, "idp-ca.pem")
	proxyCAFile := filepath.Join(dir, "proxy-ca.pem")
	writeFile(t, idpCAFile, idpCAPEM)
	writeFile(t, proxyCAFile, proxyCAPEM)

	proxyCAContent := newDynamicCAContent("proxy-ca", proxyCAFile, proxyCAPEM)
	rt, err := newDynamicCARoundTripper(proxyCAContent, idpCAFile, "", "")
	if err != nil {
		t.Fatalf("newDynamicCARoundTripper: %v", err)
	}

	mustGet(t, rt, idpServer.URL, "IdP server")
	mustGet(t, rt, proxyServer.URL, "proxy server")
}

// TestDynamicCAContentCatchesUpOnRegistration verifies that the watcher
// reads the file after each successful registration: a change that lands
// before the watch exists produces no event, and the cached content must
// not keep serving the previous bundle until some later event or restart.
func TestDynamicCAContentCatchesUpOnRegistration(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "proxy-ca.pem")
	caA, _, _ := generateCA(t)
	writeFile(t, caFile, caA)
	content := newDynamicCAContent("proxy-ca", caFile, caA)

	// the rotation lands in the registration gap: after construction
	// cached A, before the watch exists
	caB, _, _ := generateCA(t)
	writeFile(t, caFile, caB)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go content.Run(ctx)

	deadline := time.Now().Add(10 * time.Second)
	for !bytes.Equal(content.CurrentCABundleContent(), caB) {
		if time.Now().After(deadline) {
			t.Fatal("a change that lands before the watch registration must still reach the served content")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestDynamicCAContentRetriesTransientReadFailure verifies that a
// transiently failing read keeps the last valid content serving and
// retries on its own: the failure may be the mid-rotation state of an
// atomic replacement, and no later event is guaranteed to carry the
// change.
func TestDynamicCAContentRetriesTransientReadFailure(t *testing.T) {
	dir := t.TempDir()
	caFile := filepath.Join(dir, "proxy-ca.pem")
	caA, _, _ := generateCA(t)
	writeFile(t, caFile, caA)
	content := newDynamicCAContent("proxy-ca", caFile, caA)

	// the read fails while the path holds a directory, the state of a
	// rotation caught between the removal and the replacement
	if err := os.Remove(caFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(caFile, 0700); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloaded := make(chan struct{})
	go func() {
		content.reload(ctx)
		close(reloaded)
	}()

	// the last valid content stays serving while the read retries
	time.Sleep(300 * time.Millisecond)
	if !bytes.Equal(content.CurrentCABundleContent(), caA) {
		t.Fatal("a failing read must keep the last valid content serving")
	}
	select {
	case <-reloaded:
		t.Fatal("the read must keep retrying while the file fails")
	default:
	}

	// the rotation completes: the retry applies it without any event. The
	// replacement is atomic, the polling reader never sees the placeholder
	// window of a direct create
	caB, _, _ := generateCA(t)
	if err := os.Remove(caFile); err != nil {
		t.Fatal(err)
	}
	writeFileAtomically(t, caFile, caB)
	deadline := time.Now().Add(10 * time.Second)
	for !bytes.Equal(content.CurrentCABundleContent(), caB) {
		if time.Now().After(deadline) {
			t.Fatal("the retried read must apply the rotation once the file answers")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNewDynamicCARoundTripper_CertWithoutKey(t *testing.T) {
	_, err := newDynamicCARoundTripper(nil, "", "cert.pem", "")
	if err == nil {
		t.Fatal("expected error when certFile is specified without keyFile")
	}
	const want = "certFile and keyFile must be specified together"
	if err.Error() != want {
		t.Fatalf("expected %q, got %q", want, err.Error())
	}
}

func TestNewDynamicCARoundTripper_KeyWithoutCert(t *testing.T) {
	_, err := newDynamicCARoundTripper(nil, "", "", "key.pem")
	if err == nil {
		t.Fatal("expected error when keyFile is specified without certFile")
	}
	const want = "certFile and keyFile must be specified together"
	if err.Error() != want {
		t.Fatalf("expected %q, got %q", want, err.Error())
	}
}

// TestDynamicCARoundTripper_ErrorResilience verifies that corrupting the proxy
// CA file does not break existing connections — the old transport is preserved.
func TestDynamicCARoundTripper_ErrorResilience(t *testing.T) {
	proxyCAPEM, proxyCACert, proxyCAKey := generateCA(t)
	serverCert := generateServerCert(t, proxyCACert, proxyCAKey)
	server := startTLSServer(t, serverCert)

	proxyCAFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
	writeFile(t, proxyCAFile, proxyCAPEM)

	proxyCAContent := newDynamicCAContent("proxy-ca", proxyCAFile, proxyCAPEM)
	rt, err := newDynamicCARoundTripper(proxyCAContent, "", "", "")
	if err != nil {
		t.Fatalf("newDynamicCARoundTripper: %v", err)
	}

	// Corrupt the proxy CA file and drive the reload path: an unparseable
	// file must leave the last valid content serving
	writeFile(t, proxyCAFile, []byte("not-a-certificate"))
	proxyCAContent.reload(context.TODO())
	if string(proxyCAContent.CurrentCABundleContent()) != string(proxyCAPEM) {
		t.Fatal("an unparseable proxy CA file must leave the last valid content serving")
	}

	// Old transport should still work
	mustGet(t, rt, server.URL, "old transport after corrupt CA reload")
}

// TestDynamicCAContentReloadOutcome verifies that the proxy CA reload
// applies a valid rotation and rebuilds the transport, and that a file
// that no longer parses or no longer exists keeps the last valid content
// serving.
func TestDynamicCAContentReloadOutcome(t *testing.T) {
	tests := []struct {
		name  string
		apply func(t *testing.T, rt http.RoundTripper, proxyCAFile string, content *dynamicCAContent, initialCAPEM []byte, initialServerURL string)
	}{
		{
			"valid rotation",
			func(t *testing.T, rt http.RoundTripper, proxyCAFile string, content *dynamicCAContent, initialCAPEM []byte, initialServerURL string) {
				newCAPEM, newCACert, newCAKey := generateCA(t)
				serverCert := generateServerCert(t, newCACert, newCAKey)
				server := startTLSServer(t, serverCert)
				writeFile(t, proxyCAFile, newCAPEM)
				content.reload(context.TODO())
				if string(content.CurrentCABundleContent()) != string(newCAPEM) {
					t.Fatal("a valid rotation must swap the served content")
				}
				mustGet(t, rt, server.URL, "server signed by the rotated CA")
			},
		},
		{
			"unparseable file",
			func(t *testing.T, rt http.RoundTripper, proxyCAFile string, content *dynamicCAContent, initialCAPEM []byte, initialServerURL string) {
				writeFile(t, proxyCAFile, []byte("not-a-certificate"))
				content.reload(context.TODO())
				if string(content.CurrentCABundleContent()) != string(initialCAPEM) {
					t.Fatal("an unparseable file must keep the last valid content serving")
				}
				mustGet(t, rt, initialServerURL, "server signed by the initial CA after an unparseable reload")
			},
		},
		{
			"removed file",
			func(t *testing.T, rt http.RoundTripper, proxyCAFile string, content *dynamicCAContent, initialCAPEM []byte, initialServerURL string) {
				if err := os.Remove(proxyCAFile); err != nil {
					t.Fatal(err)
				}
				// a cancelled context stops the read retry after its first
				// attempt: the wired paths bound it with the watcher context
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				content.reload(ctx)
				if string(content.CurrentCABundleContent()) != string(initialCAPEM) {
					t.Fatal("a removed file must keep the last valid content serving")
				}
				mustGet(t, rt, initialServerURL, "server signed by the initial CA after the file was removed")
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxyCAPEM, proxyCACert, proxyCAKey := generateCA(t)
			serverCert := generateServerCert(t, proxyCACert, proxyCAKey)
			server := startTLSServer(t, serverCert)

			proxyCAFile := filepath.Join(t.TempDir(), "proxy-ca.pem")
			writeFile(t, proxyCAFile, proxyCAPEM)
			content := newDynamicCAContent("proxy-ca", proxyCAFile, proxyCAPEM)
			rt, err := newDynamicCARoundTripper(content, "", "", "")
			if err != nil {
				t.Fatalf("newDynamicCARoundTripper: %v", err)
			}
			mustGet(t, rt, server.URL, "server signed by the initial CA")

			tt.apply(t, rt, proxyCAFile, content, proxyCAPEM, server.URL)
		})
	}
}
