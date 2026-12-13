package server

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// CORS: the endpoints a browser app on another origin calls with fetch()
// answer cross-origin requests and preflights. Every other path answers no
// CORS at all. No answer ever allows credentials, so the browser sends no
// IdPify cookies, and none of these endpoints reads them.

// corsPolicy says how an endpoint decides which origin may read it.
type corsPolicy int

const (
	// corsPublic is for documents that are the same for everyone
	// (discovery, the key set): "*" for every origin.
	corsPublic corsPolicy = iota + 1
	// corsPerClient checks the origin against the client the endpoint
	// identifies (see corsClient).
	corsPerClient
)

// corsEndpoint is one row of the CORS table.
type corsEndpoint struct {
	methods []string
	policy  corsPolicy
}

// corsEndpoints are the endpoints that answer CORS, by root path. A
// profile route serves one of them when its alias names the root path.
var corsEndpoints = map[string]corsEndpoint{
	"/.well-known/openid-configuration":       {[]string{http.MethodGet}, corsPublic},
	"/.well-known/oauth-authorization-server": {[]string{http.MethodGet}, corsPublic},
	"/jwks":                 {[]string{http.MethodGet}, corsPublic},
	"/token":                {[]string{http.MethodPost}, corsPerClient},
	"/userinfo":             {[]string{http.MethodGet, http.MethodPost}, corsPerClient},
	"/revoke":               {[]string{http.MethodPost}, corsPerClient},
	"/introspect":           {[]string{http.MethodPost}, corsPerClient},
	"/par":                  {[]string{http.MethodPost}, corsPerClient},
	"/device_authorization": {[]string{http.MethodPost}, corsPerClient},
}

// maxPreflightHeaders is the most request header names a preflight may
// ask for.
const maxPreflightHeaders = 20

// handleCORS registers h at path for the methods of the table row root,
// wrapped with the row's policy, and the path's preflight at OPTIONS.
func (s *Server) handleCORS(mux *http.ServeMux, root, path string, h http.HandlerFunc) error {
	ep, ok := corsEndpoints[root]
	if !ok {
		return fmt.Errorf("%q is not an endpoint that answers CORS", root)
	}
	role, ok := rootRoles[root]
	if !ok {
		return fmt.Errorf("%q has no outage role", root)
	}
	h = s.outageWrap(role, h)
	for _, m := range ep.methods {
		mux.HandleFunc(m+" "+path, s.corsWrap(ep, h))
	}
	mux.HandleFunc(http.MethodOptions+" "+path, s.corsPreflight(ep))
	return nil
}

// mustHandleCORS is handleCORS for IdPify's own routes, whose root paths
// are in the table.
func (s *Server) mustHandleCORS(mux *http.ServeMux, root, path string, h http.HandlerFunc) {
	if err := s.handleCORS(mux, root, path, h); err != nil {
		panic(err)
	}
}

// corsWrap adds the CORS response headers of ep's policy to h's answers.
func (s *Server) corsWrap(ep corsEndpoint, h http.HandlerFunc) http.HandlerFunc {
	if ep.policy == corsPublic {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			h(w, r)
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		if origin == "" {
			h(w, r)
			return
		}
		st := &corsState{origin: origin}
		cw := &corsWriter{ResponseWriter: w, decide: func() { s.corsDecide(w.Header(), r, st) }}
		h(cw, r.WithContext(context.WithValue(r.Context(), corsKey{}, st)))
		cw.once() // an answer without a body
	}
}

// corsKey is the context key of a request's corsState.
type corsKey struct{}

// corsState is what an endpoint learned about a cross-origin request: the
// origin and the client it identified, if any.
type corsState struct {
	origin  string
	client  *store.Client
	refused bool // the token endpoint refused the origin
}

// corsClient records c as the client the request is for, once the
// endpoint has identified it, so the answer is readable only by c's
// origins. It returns the request's Origin when c does not allow it, and
// "" when it does or the request has none; only the token endpoint
// refuses such a request (corsRefuse).
func (s *Server) corsClient(r *http.Request, c *store.Client) string {
	if st, ok := r.Context().Value(corsKey{}).(*corsState); ok {
		st.client = c
	}
	if o := r.Header.Get("Origin"); o != "" && !clientAllowsOrigin(c, o) {
		return o
	}
	return ""
}

// corsRefuse marks the request's origin as refused by the token endpoint,
// and returns the answer: the refusal is readable by an origin of any
// client, as when no client was identified.
func corsRefuse(r *http.Request, origin string, c *store.Client) oauthError {
	if st, ok := r.Context().Value(corsKey{}).(*corsState); ok {
		st.refused = true
	}
	return oauthError{400, "invalid_request", fmt.Sprintf("origin %s is not allowed for client %s: register a redirect URI on that origin or add it to the client's allowed_origins (or turn on allow_any_origin)", origin, c.ID)}
}

// corsDecide sets Access-Control-Allow-Origin when the request's origin
// may read the answer: an origin of the identified client, or, when no
// client was identified, an origin of any client, so the app can read why
// its request failed.
func (s *Server) corsDecide(h http.Header, r *http.Request, st *corsState) {
	var ok bool
	if st.client != nil && !st.refused {
		ok = clientAllowsOrigin(st.client, st.origin)
	} else {
		ok = s.anyClientAllows(st.origin)
	}
	if ok {
		h.Set("Access-Control-Allow-Origin", st.origin)
		h.Set("Access-Control-Expose-Headers", "WWW-Authenticate, DPoP-Nonce")
		return
	}
	id := ""
	if st.client != nil {
		id = st.client.ID
	}
	s.log.Info("cors origin not allowed", "origin", st.origin, "path", r.URL.Path, "client", id,
		"hint", "add it to the client's redirect URIs or allowed_origins")
}

// corsWriter calls decide once, before the first byte of the answer.
type corsWriter struct {
	http.ResponseWriter
	decide  func()
	decided bool
}

func (w *corsWriter) once() {
	if !w.decided {
		w.decided = true
		w.decide()
	}
}

func (w *corsWriter) WriteHeader(code int) { w.once(); w.ResponseWriter.WriteHeader(code) }

func (w *corsWriter) Write(b []byte) (int, error) { w.once(); return w.ResponseWriter.Write(b) }

func (w *corsWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// corsPreflight answers OPTIONS for an endpoint of the table. A request
// without Origin or Access-Control-Request-Method is not a preflight and
// gets 405, as the endpoint answered OPTIONS before.
func (s *Server) corsPreflight(ep corsEndpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin, method := r.Header.Get("Origin"), r.Header.Get("Access-Control-Request-Method")
		if origin == "" || method == "" {
			w.Header().Set("Allow", strings.Join(append(slices.Clone(ep.methods), http.MethodOptions), ", "))
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ep.policy == corsPerClient {
			w.Header().Add("Vary", "Origin")
		}
		headers, err := preflightHeaders(r.Header.Values("Access-Control-Request-Headers"))
		switch {
		case !slices.Contains(ep.methods, method):
			err = fmt.Errorf("CORS preflight refused: method %s is not allowed here; use %s", method, strings.Join(ep.methods, " or "))
		case err != nil:
		case ep.policy == corsPerClient && !s.preflightAllows(origin):
			err = fmt.Errorf("CORS preflight refused: origin %s is not registered for any client; add it to a client's redirect URIs or allowed_origins", origin)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		h := w.Header()
		if ep.policy == corsPublic {
			h.Set("Access-Control-Allow-Origin", "*")
		} else {
			h.Set("Access-Control-Allow-Origin", origin)
		}
		h.Set("Access-Control-Allow-Methods", strings.Join(ep.methods, ", "))
		if len(headers) > 0 {
			h.Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
		}
		if age := s.cfg.CORSMaxAge(); age > 0 {
			h.Set("Access-Control-Max-Age", strconv.Itoa(int(age.Seconds())))
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// preflightHeaders splits Access-Control-Request-Headers into names and
// checks that each is an HTTP field name and that there are not too many.
func preflightHeaders(lines []string) ([]string, error) {
	var names []string
	for _, line := range lines {
		for part := range strings.SplitSeq(line, ",") {
			name := strings.TrimSpace(part)
			if name == "" {
				continue
			}
			if !validFieldName(name) {
				return nil, fmt.Errorf("CORS preflight refused: %q is not a valid header name", name)
			}
			names = append(names, name)
		}
	}
	if len(names) > maxPreflightHeaders {
		return nil, fmt.Errorf("CORS preflight refused: %d request headers, at most %d", len(names), maxPreflightHeaders)
	}
	return names, nil
}

// validFieldName reports whether s is an RFC 9110 token.
func validFieldName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// preflightAllows reports whether a preflight from origin passes: the
// origin is an allowed origin of some client, which includes every origin
// but "null" while some client allows any origin. The client is not known
// before the actual request, whose answer is checked against it.
func (s *Server) preflightAllows(origin string) bool {
	return s.anyClientAllows(origin)
}

// anyClientAllows reports whether origin is an allowed origin of some
// client.
func (s *Server) anyClientAllows(origin string) bool {
	for _, c := range s.store.Clients() {
		if clientAllowsOrigin(c, origin) {
			return true
		}
	}
	return false
}

// clientAllowsOrigin reports whether origin is one of c's allowed
// origins: the origin of one of its http or https redirect URIs, or an
// entry of its allowed_origins, or any origin when c has
// allow_any_origin. "null" never is: it marks a sandboxed or file:
// document, not an origin.
func clientAllowsOrigin(c *store.Client, origin string) bool {
	if origin == "null" {
		return false
	}
	if c.AllowAnyOrigin {
		return true
	}
	for _, u := range c.RedirectURIs {
		if o, ok := config.RedirectOrigin(u); ok && o == origin {
			return true
		}
	}
	for _, v := range c.AllowedOrigins {
		if o, err := config.NormalizeOrigin(v); err == nil && o == origin {
			return true
		}
	}
	return false
}

// webOriginAllowed reports whether a web-message response may go to
// origin: it is an entry of c's allowed_origins, or c has
// allow_any_origin. Unlike clientAllowsOrigin, the origin of a redirect
// URI alone is not enough, as Auth0 wants it among the Allowed Web
// Origins.
func webOriginAllowed(c *store.Client, origin string) bool {
	if c.AllowAnyOrigin {
		return true
	}
	for _, v := range c.AllowedOrigins {
		if o, err := config.NormalizeOrigin(v); err == nil && o == origin {
			return true
		}
	}
	return false
}
