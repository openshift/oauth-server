package osinserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openshift/osin"
	"github.com/openshift/osincli"
	"golang.org/x/oauth2"

	"github.com/openshift/oauth-server/pkg/osinserver/teststorage"
)

func TestClientCredentialFlow(t *testing.T) {
	storage := teststorage.New()
	storage.Clients["test"] = &osin.DefaultClient{
		Id:          "test",
		Secret:      "secret",
		RedirectUri: "http://localhost/redirect",
	}
	oauthServer := New(
		NewDefaultServerConfig(),
		storage,
		AuthorizeHandlerFunc(func(ar *osin.AuthorizeRequest, resp *osin.Response, w http.ResponseWriter) (bool, error) {
			ar.Authorized = true
			return false, nil
		}),
		AccessHandlerFunc(func(ar *osin.AccessRequest, w http.ResponseWriter) error {
			ar.Authorized = true
			ar.GenerateRefresh = false
			return nil
		}),
		NewDefaultErrorHandler(),
	)
	mux := http.NewServeMux()
	oauthServer.Install(mux, "")
	server := httptest.NewServer(mux)

	config := &oauth2.Config{
		ClientID:     "test",
		ClientSecret: "secret",
		Scopes:       []string{"a_scope"},
		Endpoint: oauth2.Endpoint{
			AuthURL:  server.URL + "/authorize",
			TokenURL: server.URL + "/token",
		},
	}

	token, err := config.PasswordCredentialsToken(context.TODO(), config.ClientID, config.ClientSecret)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !token.Valid() {
		t.Fatal("invalid token")
	}

	if storage.AccessData == nil {
		t.Fatalf("unexpected nil access data")
	}
}

func TestAuthorizeStartFlow(t *testing.T) {
	storage := teststorage.New()
	oauthServer := New(
		NewDefaultServerConfig(),
		storage,
		AuthorizeHandlerFunc(func(ar *osin.AuthorizeRequest, resp *osin.Response, w http.ResponseWriter) (bool, error) {
			ar.Authorized = true
			return false, nil
		}),
		AccessHandlerFunc(func(ar *osin.AccessRequest, w http.ResponseWriter) error {
			ar.Authorized = true
			ar.GenerateRefresh = false
			return nil
		}),
		NewDefaultErrorHandler(),
	)
	mux := http.NewServeMux()
	oauthServer.Install(mux, "")
	server := httptest.NewServer(mux)

	ch := make(chan *osincli.AccessData, 1)
	var oaclient *osincli.Client
	var authReq *osincli.AuthorizeRequest
	assertServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := authReq.HandleRequest(r)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tokenReq := oaclient.NewAccessRequest(osincli.AUTHORIZATION_CODE, data)
		token, err := tokenReq.GetToken()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		ch <- token
	}))

	storage.Clients["test"] = &osin.DefaultClient{
		Id:          "test",
		Secret:      "secret",
		RedirectUri: assertServer.URL + "/assert",
	}
	oaclientConfig := &osincli.ClientConfig{
		ClientId:     "test",
		ClientSecret: "secret",
		RedirectUrl:  assertServer.URL + "/assert",
		AuthorizeUrl: server.URL + "/authorize",
		TokenUrl:     server.URL + "/token",
	}
	osinclient, err := osincli.NewClient(oaclientConfig)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	oaclient = osinclient
	authReq = oaclient.NewAuthorizeRequest(osincli.CODE)

	config := &oauth2.Config{
		ClientID:     "test",
		ClientSecret: "",
		Scopes:       []string{"a_scope"},
		Endpoint: oauth2.Endpoint{
			AuthURL:  server.URL + "/authorize",
			TokenURL: server.URL + "/token",
		},
		RedirectURL: assertServer.URL + "/assert",
	}
	url := config.AuthCodeURL("")
	client := http.Client{ /*CheckRedirect: func(req *http.Request, via []*http.Request) error {
			t.Logf("redirect (%d): to %s, %#v", len(via), req.URL, req)
			return nil
		}*/}
	if _, err := client.Get(url); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	token := <-ch
	if token.AccessToken == "" {
		t.Errorf("unexpected empty access token: %#v", token)
	}
}

// TestNoDuplicateHeadersInErrorResponse verifies that Cache-Control, Pragma, and Expires headers appear exactly once in OAuth error responses.
func TestNoDuplicateHeadersInOAuthResponses(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		method   string
	}{
		{"token endpoint", "/token", "POST"},
		{"authorize endpoint", "/authorize", "GET"},
		{"info endpoint", "/info", "GET"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			storage := teststorage.New()

			oauthServer := New(
				NewDefaultServerConfig(),
				storage,
				AuthorizeHandlerFunc(func(ar *osin.AuthorizeRequest, resp *osin.Response, w http.ResponseWriter) (bool, error) {
					ar.Authorized = true
					return false, nil
				}),
				AccessHandlerFunc(func(ar *osin.AccessRequest, w http.ResponseWriter) error {
					ar.Authorized = true
					ar.GenerateRefresh = false
					return nil
				}),
				NewDefaultErrorHandler(),
			)

			mux := http.NewServeMux()
			oauthServer.Install(mux, "")
			handler := withStandardHeadersForTest(mux)
			server := httptest.NewServer(handler)
			defer server.Close()

			// Make request to the endpoint
			var resp *http.Response
			var err error
			if tt.method == "POST" {
				resp, err = http.Post(
					server.URL+tt.endpoint,
					"application/x-www-form-urlencoded",
					nil,
				)
			} else {
				resp, err = http.Get(server.URL + tt.endpoint)
			}
			if err != nil {
				t.Fatalf("unexpected error making request: %v", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					t.Errorf("failed to close response body: %v", err)
				}
			}()

			// Check headers
			t.Logf("Response Status: %s", resp.Status)
			t.Logf("All Headers: %v", resp.Header)

			headers := []string{"Cache-Control", "Pragma", "Expires"}

			for _, headerName := range headers {
				values := resp.Header.Values(headerName)
				t.Logf("Header '%s' has %d value(s): %v", headerName, len(values), values)

				if len(values) != 1 {
					t.Errorf("Header '%s' should appear exactly once, but found %d occurrences: %v",
						headerName, len(values), values)
				}
			}
		})
	}
}

// Helper to simulate standard headers middleware
func withStandardHeadersForTest(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate")
		h.Set("Pragma", "no-cache")
		h.Set("Expires", "0")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-DNS-Prefetch-Control", "off")

		handler.ServeHTTP(w, r)
	})
}
