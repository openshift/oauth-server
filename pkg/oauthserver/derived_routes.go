package oauthserver

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// derivedRoutes claims the routes derived from identity provider names, so
// a colliding or escaping route fails candidate construction with an error
// instead of panicking the mux on duplicate registration. The claim must
// happen before any registration: a panic would kill the process serving
// the previous generation.
type derivedRoutes struct {
	owners map[string]string // normalized route -> provider name
	// mux applies the same conflict rules http.ServeMux applies at
	// registration, so a pattern-language conflict between claimed routes
	// is a rejected candidate, not a panic in the reload goroutine.
	mux *http.ServeMux
}

func newDerivedRoutes() *derivedRoutes {
	return &derivedRoutes{
		owners: map[string]string{},
		mux:    http.NewServeMux(),
	}
}

// claim returns the route for the provider under prefix, or an error when
// the route escapes the prefix, or another provider already claimed a route
// that http.ServeMux cannot register alongside it.
func (d *derivedRoutes) claim(prefix, provider string) (string, error) {
	// a ".." component survives the encoding and path.Join resolves it
	// away, so the joined route can name a provider the input never
	// spelled; reject the component the cleaner removes
	for _, component := range strings.Split(provider, "/") {
		if component == ".." {
			return "", fmt.Errorf("identity provider %q contains a \"..\" path component", provider)
		}
	}
	segment := urlSegment(provider)
	route := path.Join(prefix, segment)
	// a name that is empty or collapses to "." joins into the prefix itself
	if route == prefix || !strings.HasPrefix(route, prefix+"/") {
		return "", fmt.Errorf("identity provider %q produces route %q that does not stay under %s", provider, route, prefix)
	}
	if other, ok := d.owners[route]; ok {
		return "", fmt.Errorf("identity providers %q and %q produce the same route %q", other, provider, route)
	}
	if err := d.register(route, provider); err != nil {
		return "", err
	}
	d.owners[route] = provider
	return route, nil
}

// register applies the http.ServeMux registration rules to the route.
// http.ServeMux panics on conflicting registrations, so the panic is
// recovered here and reported as a rejected candidate.
func (d *derivedRoutes) register(route, provider string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("identity provider %q produces route %q that http.ServeMux rejects: %v", provider, route, r)
		}
	}()
	d.mux.Handle(route, http.NotFoundHandler())
	return nil
}

// urlSegment canonically encodes a provider name as a URL path segment,
// the same escaping a Location redirect built from the name carries, so
// the route pattern and the redirect address stay one string. Escaping %
// keeps distinct names on distinct decoded patterns, which ServeMux would
// read as overlaps and panic the second registration. Escaping { and }
// keeps braces literal, which ServeMux would read as wildcard syntax.
func urlSegment(name string) string {
	return (&url.URL{Path: name}).EscapedPath()
}
