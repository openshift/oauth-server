package headers

import (
	"net/http"
	"sync"

	osinv1 "github.com/openshift/api/osin/v1"
)

const (
	authzHeader      = "Authorization"
	headerCopyPrefix = "oauth.openshift.io:" // will never conflict because : is not a valid header key
)

func preservedHeaders(oauthConfig *osinv1.OAuthConfig) []string {
	// compile a list of headers that should be preserved lest any handler in the kube chain deletes them
	// so that WithOAuth can use them even after WithAuthentication deletes them
	// WithOAuth sees users' passwords and can mint tokens so this is not really an issue
	preservedHeaders := make([]string, 0)
	for _, identityProvider := range oauthConfig.IdentityProviders {
		switch provider := identityProvider.Provider.Object.(type) {
		case *osinv1.RequestHeaderIdentityProvider:
			preservedHeaders = append(preservedHeaders, provider.Headers...)
			preservedHeaders = append(preservedHeaders, provider.PreferredUsernameHeaders...)
			preservedHeaders = append(preservedHeaders, provider.NameHeaders...)
			preservedHeaders = append(preservedHeaders, provider.EmailHeaders...)
		}
	}

	return preservedHeaders
}

// PreservedHeaders holds the header list that must survive the kube chain.
// The list is config-lifetime: a configuration reload replaces it with Update
// while the handler chain keeps serving, so the middleware reads it per
// request instead of freezing it at construction.
type PreservedHeaders struct {
	mu      sync.RWMutex
	headers []string
}

func NewPreservedHeaders(oauthConfig osinv1.OAuthConfig) *PreservedHeaders {
	p := &PreservedHeaders{}
	p.Update(oauthConfig)
	return p
}

// Update replaces the preserved header list. Requests already past a
// middleware may still use the previous list.
func (p *PreservedHeaders) Update(oauthConfig osinv1.OAuthConfig) {
	headers := append(preservedHeaders(&oauthConfig), authzHeader)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.headers = headers
}

func (p *PreservedHeaders) list() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.headers
}

// WithPreserve captures the preserved header values before the kube chain
// deletes them, under the oauth.openshift.io prefix.
func (p *PreservedHeaders) WithPreserve(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, header := range p.list() {
			if vv, ok := r.Header[header]; ok {
				headerCopy := headerCopyPrefix + header
				r.Header[headerCopy] = vv // capture the values before they are deleted
			}
		}

		handler.ServeHTTP(w, r)
	})
}

// WithRestore adds the preserved header values back for use in OAuth flows,
// after the kube chain deleted them.
func (p *PreservedHeaders) WithRestore(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, header := range p.list() {
			headerCopy := headerCopyPrefix + header
			if vv, ok := r.Header[headerCopy]; ok {
				r.Header[header] = vv // add them back afterwards for use in OAuth flows
				delete(r.Header, headerCopy)
			}
		}

		handler.ServeHTTP(w, r)
	})
}
