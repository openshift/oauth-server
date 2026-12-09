package oauthserver

import (
	"context"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	oauthapi "github.com/openshift/api/oauth/v1"
	osinv1 "github.com/openshift/api/osin/v1"
	"github.com/openshift/library-go/pkg/config/helpers"
	"k8s.io/apimachinery/pkg/util/wait"
	genericapiserver "k8s.io/apiserver/pkg/server"
)

func TestGetSessionSecretsWithoutFile(t *testing.T) {
	if _, err := getSessionSecrets(""); err == nil {
		t.Error("expected an error when no sessionSecretsFile is configured")
	}
}

func TestNewSessionSecrets(t *testing.T) {
	secrets := newSessionSecrets()
	if len(secrets) != 2 {
		t.Fatalf("expected a signing and an encryption secret, got %d", len(secrets))
	}
	for _, secret := range secrets {
		if len(secret) == 0 {
			t.Fatal("expected non-empty generated secrets")
		}
	}
}

func TestGetMissingSessionSecretsFile(t *testing.T) {
	_, err := getSessionSecrets("missing")
	if err == nil {
		t.Errorf("Expected error, got none")
	}
}

func TestGetInvalidSessionSecretsFile(t *testing.T) {
	tmpfile, err := ioutil.TempFile("", "invalid.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer os.Remove(tmpfile.Name())

	if err := ioutil.WriteFile(tmpfile.Name(), []byte("invalid content"), os.FileMode(0600)); err != nil {
		t.Fatal(err)
	}

	_, err = getSessionSecrets(tmpfile.Name())
	if err == nil {
		t.Errorf("Expected error, got none")
	}
}

func TestGetEmptySessionSecretsFile(t *testing.T) {
	tmpfile, err := ioutil.TempFile("", "empty.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer os.Remove(tmpfile.Name())

	secrets := &osinv1.SessionSecrets{
		Secrets: []osinv1.SessionSecret{},
	}

	yaml, err := helpers.WriteYAML(secrets, osinv1.Install)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}
	if err := ioutil.WriteFile(tmpfile.Name(), []byte(yaml), os.FileMode(0600)); err != nil {
		t.Fatal(err)
	}

	_, err = getSessionSecrets(tmpfile.Name())
	if err == nil {
		t.Errorf("Expected error, got none")
	}
}

// TestProxyCAIntegration verifies that multiple transports created via
// transportFor all pick up a proxy CA file rotation.
// TestProxyCAIntegration verifies that the config constructor registers the
// proxy CA watcher hook and that multiple transports created via transportFor
// all pick up a proxy CA file rotation.
func TestProxyCAIntegration(t *testing.T) {
	proxyCA1PEM, proxyCA1Cert, proxyCA1Key := generateCA(t)
	server1Cert := generateServerCert(t, proxyCA1Cert, proxyCA1Key)
	server1 := startTLSServer(t, server1Cert)

	proxyCA2PEM, proxyCA2Cert, proxyCA2Key := generateCA(t)
	server2Cert := generateServerCert(t, proxyCA2Cert, proxyCA2Key)
	server2 := startTLSServer(t, server2Cert)

	dir := t.TempDir()
	proxyCAFile := filepath.Join(dir, "proxy-ca.pem")
	writeFile(t, proxyCAFile, proxyCA1PEM)

	// build through the real construction path so the wiring the server
	// performs is what gets tested
	decoded, err := DecodeOsinServerConfig(serializeReloadTestConfig(t, newReloadTestConfig(denyAllProvider("first"))))
	if err != nil {
		t.Fatal(err)
	}
	decoded.OAuthConfig.ProxyTrustedCA = proxyCAFile
	deps := &OAuthProcessDependencies{BootstrapUserDataGetter: disabledBootstrapUser{}}
	extra, err := newExtraOAuthConfig(deps, decoded.OAuthConfig)
	if err != nil {
		t.Fatalf("newExtraOAuthConfig: %v", err)
	}
	c := &OAuthServerConfig{ExtraOAuthConfig: *extra}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	hook := c.ExtraOAuthConfig.proxyCAWatcherHook
	if hook == nil {
		t.Fatal("expected the config constructor to register the proxy CA watcher hook")
	}
	if err := hook(genericapiserver.PostStartHookContext{Context: ctx}); err != nil {
		t.Fatalf("post-start hook: %v", err)
	}

	rt1, err := c.transportFor("", "", "")
	if err != nil {
		t.Fatalf("transportFor (1): %v", err)
	}
	rt2, err := c.transportFor("", "", "")
	if err != nil {
		t.Fatalf("transportFor (2): %v", err)
	}

	transports := []struct {
		name string
		rt   http.RoundTripper
	}{
		{"rt1", rt1},
		{"rt2", rt2},
	}
	for _, tr := range transports {
		mustGet(t, tr.rt, server1.URL, fmt.Sprintf("%s: server signed by initial proxy CA", tr.name))
	}

	// Rotate the proxy CA
	writeFile(t, proxyCAFile, proxyCA2PEM)

	for _, tr := range transports {
		err := wait.PollUntilContextTimeout(t.Context(), 50*time.Millisecond, 10*time.Second, false, func(ctx context.Context) (bool, error) {
			resp, err := doRequest(t, tr.rt, server2.URL)
			if err != nil {
				return false, nil
			}
			_ = resp.Body.Close()
			return true, nil
		})
		if err != nil {
			t.Fatalf("%s: timed out waiting for proxy CA reload", tr.name)
		}
	}
}

// TestServiceAccountClientGetterReusedPerGrantMethod verifies that the
// process-lifetime getters are reused across constructions: the same
// method returns the same instance, bounding the vendored broadcasters to
// one per method.
func TestServiceAccountClientGetterReusedPerGrantMethod(t *testing.T) {
	deps := &OAuthProcessDependencies{
		ServiceAccountClientGetters: NewServiceAccountClientGetters(nil, nil, nil, nil),
	}

	first, err := deps.ServiceAccountClientGetter(oauthapi.GrantHandlerAuto)
	if err != nil {
		t.Fatal(err)
	}
	second, err := deps.ServiceAccountClientGetter(oauthapi.GrantHandlerAuto)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("the same grant method must reuse the process-lifetime getter")
	}

	other, err := deps.ServiceAccountClientGetter(oauthapi.GrantHandlerDeny)
	if err != nil {
		t.Fatal(err)
	}
	if other == first {
		t.Fatal("a different grant method must use its own getter")
	}
}

// TestServiceAccountClientGetterRejectsUnknownMethod verifies that a grant
// method outside the known set fails construction instead of reaching the
// getter.
func TestServiceAccountClientGetterRejectsUnknownMethod(t *testing.T) {
	deps := &OAuthProcessDependencies{
		ServiceAccountClientGetters: NewServiceAccountClientGetters(nil, nil, nil, nil),
	}
	if _, err := deps.ServiceAccountClientGetter(oauthapi.GrantHandlerType("bogus")); err == nil {
		t.Fatal("an unknown grant method must fail construction")
	}
}

func TestConfigureTransport_NoProxyCA(t *testing.T) {
	transport, err := configureTransport("")
	if err != nil {
		t.Fatalf("configureTransport: %v", err)
	}
	if transport.builderFunc == nil {
		t.Fatal("expected transport builder to be set")
	}
	if transport.watcherHook != nil {
		t.Fatal("expected no watcher hook when proxy CA is empty")
	}
}

func TestConfigureTransport_ProxyCAFileNotFound(t *testing.T) {
	if _, err := configureTransport("/nonexistent/proxy-ca.pem"); err == nil {
		t.Fatal("expected error for nonexistent proxy CA file")
	}
}

func TestGetValidSessionSecretsFile(t *testing.T) {
	tmpfile, err := ioutil.TempFile("", "valid.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer os.Remove(tmpfile.Name())

	secrets := &osinv1.SessionSecrets{
		Secrets: []osinv1.SessionSecret{
			{Authentication: strings.Repeat("a", 32), Encryption: strings.Repeat("e", 32)},
			{Authentication: strings.Repeat("b", 32), Encryption: strings.Repeat("f", 32)},
		},
	}
	expectedSecrets := [][]byte{[]byte(strings.Repeat("a", 32)), []byte(strings.Repeat("e", 32)), []byte(strings.Repeat("b", 32)), []byte(strings.Repeat("f", 32))}

	yaml, err := helpers.WriteYAML(secrets, osinv1.Install)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}
	if err := ioutil.WriteFile(tmpfile.Name(), []byte(yaml), os.FileMode(0600)); err != nil {
		t.Fatal(err)
	}

	readSecrets, err := getSessionSecrets(tmpfile.Name())
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}
	if !reflect.DeepEqual(readSecrets, expectedSecrets) {
		t.Errorf("Unexpected %v, got %v", expectedSecrets, readSecrets)
	}
}
