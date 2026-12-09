package headers

import (
	"net/http/httptest"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	osinv1 "github.com/openshift/api/osin/v1"
)

func requestHeaderConfig(headers ...string) *osinv1.OAuthConfig {
	return &osinv1.OAuthConfig{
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

// roundtrip runs the preservation roundtrip on a request: Preserve captures
// the listed headers, the deleter stands in for the kube chain that strips
// them, Restore adds the preserved ones back. The probe answers with the
// comma-joined candidates that survived.
func roundtrip(t *testing.T, list []string, candidates ...string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/login", nil)
	for _, header := range candidates {
		req.Header.Set(header, "value")
	}

	Preserve(req, list)
	for _, header := range candidates {
		req.Header.Del(header)
	}
	Restore(req, list)

	survived := make([]string, 0)
	for _, header := range candidates {
		if _, ok := req.Header[header]; ok {
			survived = append(survived, header)
		}
	}
	return strings.Join(survived, ",")
}

func TestPreservedHeadersSurviveRoundtrip(t *testing.T) {
	list := List(requestHeaderConfig("X-Old"))
	if got := roundtrip(t, list, "X-Old"); got != "X-Old" {
		t.Fatalf("expected the preserved header to survive the roundtrip, got %q", got)
	}
}

func TestPreservedHeadersListExcludesUnlistedHeaders(t *testing.T) {
	list := List(requestHeaderConfig("X-Old"))
	if got := roundtrip(t, list, "X-Old", "X-Unlisted"); got != "X-Old" {
		t.Fatalf("expected only the listed header to survive the roundtrip, got %q", got)
	}
}

func TestListIncludesAuthorization(t *testing.T) {
	list := List(requestHeaderConfig("X-Old"))
	if got := roundtrip(t, list, "X-Old", "Authorization"); got != "X-Old,Authorization" {
		t.Fatalf("expected the Authorization header to always be preserved, got %q", got)
	}
}
