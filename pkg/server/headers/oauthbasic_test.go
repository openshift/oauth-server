package headers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	osinv1 "github.com/openshift/api/osin/v1"
)

func requestHeaderConfig(headers ...string) osinv1.OAuthConfig {
	return osinv1.OAuthConfig{
		IdentityProviders: []osinv1.IdentityProvider{
			{
				Name:          "requestheader",
				MappingMethod: "claim",
				Provider: runtime.RawExtension{
					Object: &osinv1.RequestHeaderIdentityProvider{
						TypeMeta: metav1.TypeMeta{
							APIVersion: osinv1.GroupVersion.String(),
							Kind:       "RequestHeaderIdentityProvider",
						},
						Headers: headers,
					},
				},
			},
		},
	}
}

// chainProbe wires the full preservation roundtrip: Preserve captures the
// candidate headers, the deleter stands in for the kube chain that strips
// them, Restore adds the preserved ones back. The probe answers with the
// comma-joined candidates that survived.
func chainProbe(p *PreservedHeaders, candidates ...string) http.Handler {
	deleter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, header := range candidates {
			r.Header.Del(header)
		}
		p.WithRestore(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			survived := make([]string, 0)
			for _, header := range candidates {
				if _, ok := r.Header[header]; ok {
					survived = append(survived, header)
				}
			}
			w.Write([]byte(strings.Join(survived, ",")))
		})).ServeHTTP(w, r)
	})
	return p.WithPreserve(deleter)
}

func probeRequest(t *testing.T, handler http.Handler, headers map[string]string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/login", nil)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Body.String()
}

func TestPreservedHeadersSurviveChain(t *testing.T) {
	p := NewPreservedHeaders(requestHeaderConfig("X-Old"))
	handler := chainProbe(p, "X-Old")

	if got := probeRequest(t, handler, map[string]string{"X-Old": "value"}); got != "X-Old" {
		t.Fatalf("expected the preserved header to survive the chain, got %q", got)
	}
}

func TestPreservedHeadersUpdate(t *testing.T) {
	p := NewPreservedHeaders(requestHeaderConfig("X-Old"))
	p.Update(requestHeaderConfig("X-New"))
	handler := chainProbe(p, "X-Old", "X-New")

	// the new header survives and the old one no longer does
	got := probeRequest(t, handler, map[string]string{"X-Old": "old", "X-New": "new"})
	if got != "X-New" {
		t.Fatalf("expected only the updated header to survive the chain, got %q", got)
	}
}
