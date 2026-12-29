package server

import (
	"net/http"
	"slices"
	"strings"
)

// loopbackRule says how far a requested redirect URI may differ from a
// registered loopback one: only in its port, on which hosts.
type loopbackRule int

const (
	// loopbackRFC is RFC 8252 section 7.3: any port on the loopback IP
	// addresses 127.0.0.1 and [::1]. IdPify's own paths and Google.
	loopbackRFC loopbackRule = iota
	// loopbackWithLocalhost also ignores the port of localhost (Entra ID).
	loopbackWithLocalhost
	// loopbackExact matches exactly, port included (Okta, Auth0, Cognito).
	loopbackExact
	// loopbackPortless ignores the port of localhost, 127.0.0.1 and [::1]
	// only for a URI registered without a port (Keycloak).
	loopbackPortless
)

// loopbackFor is the loopback rule at the path of an authorization
// request: the profile's at its provider's paths (and at /authorize when
// that is the provider's own, as for Auth0), RFC 8252's at IdPify's.
func (s *Server) loopbackFor(r *http.Request) loopbackRule {
	if s.onProviderSurface(r) || (s.prof.loopbackAtAuthorize && r.URL.Path == "/authorize") {
		return s.prof.loopback
	}
	return loopbackRFC
}

// redirectMatches reports whether requested is one of the registered
// redirect URIs: exactly, or, as the rule allows, a registered http
// loopback URI with another port or none. Everything but the port is
// compared as written: scheme, host, path and query, and a URI with user
// information or a fragment never matches that way.
func redirectMatches(registered []string, requested string, rule loopbackRule) bool {
	if slices.Contains(registered, requested) {
		return true
	}
	if rule == loopbackExact {
		return false
	}
	host, rest, ok := splitLoopback(requested)
	if !ok || !loopbackHost(host, rule) {
		return false
	}
	for _, reg := range registered {
		if h, r, ok := splitLoopback(reg); ok && h == host && r == rest && (rule != loopbackPortless || hasNoPort(reg, h)) {
			return true
		}
	}
	return false
}

// splitLoopback splits an http URI into its host (without the port) and
// everything after the authority, refusing user information, a fragment,
// an empty port and a port that is not digits.
func splitLoopback(uri string) (host, rest string, ok bool) {
	after, found := strings.CutPrefix(uri, "http://")
	if !found || strings.Contains(uri, "#") {
		return "", "", false
	}
	end := strings.IndexAny(after, "/?")
	if end < 0 {
		end = len(after)
	}
	authority, rest := after[:end], after[end:]
	if strings.Contains(authority, "@") {
		return "", "", false
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		i := strings.Index(authority, "]")
		if i < 0 {
			return "", "", false
		}
		host, port = authority[:i+1], authority[i+1:]
	} else if i := strings.Index(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i:]
	}
	if port != "" {
		digits := port[1:]
		if port[0] != ':' || digits == "" || len(digits) > 5 || strings.Trim(digits, "0123456789") != "" {
			return "", "", false
		}
	}
	return host, rest, host != ""
}

// loopbackHost reports whether the rule lets host's port differ.
func loopbackHost(host string, rule loopbackRule) bool {
	switch host {
	case "127.0.0.1", "[::1]":
		return rule == loopbackRFC || rule == loopbackWithLocalhost || rule == loopbackPortless
	case "localhost":
		return rule == loopbackWithLocalhost || rule == loopbackPortless
	}
	return false
}

// hasNoPort reports whether the http URI uri, whose host splitLoopback
// gave as host, names no port.
func hasNoPort(uri, host string) bool {
	return !strings.HasPrefix(strings.TrimPrefix(uri, "http://"+host), ":")
}
