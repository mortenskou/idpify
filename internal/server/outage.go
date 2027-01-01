package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Outages make endpoints slow or unavailable on purpose (config.Outage),
// so apps can be tested against a provider that is down. They are set
// through the test API, the admin page or the configuration file, live in
// memory, and are checked by outageWrap, which wraps every endpoint of a
// role: the CORS table's endpoints at their root and profile paths
// (handleCORS), profile routes with an outage role, and SAML metadata.

// activeOutage is an outage in effect. Remaining is the number of requests
// it still affects, -1 for no limit.
type activeOutage struct {
	ID string `json:"id"`
	config.Outage
	Remaining  int  `json:"remaining"`
	Configured bool `json:"configured"`
}

// outageList is the outages in effect, in the order they were added.
type outageList struct {
	mu   sync.Mutex
	list []*activeOutage
}

// maxHang is the longest a hanging request is held before its connection
// is closed.
const maxHang = 5 * time.Minute

// rootRoles maps the root paths of the CORS table to their outage roles.
var rootRoles = map[string]string{
	"/.well-known/openid-configuration":       "discovery",
	"/.well-known/oauth-authorization-server": "discovery",
	"/jwks":                 "jwks",
	"/token":                "token",
	"/userinfo":             "userinfo",
	"/introspect":           "introspect",
	"/revoke":               "revoke",
	"/par":                  "par",
	"/device_authorization": "device_authorization",
}

// addOutage checks o against the stored clients and puts it into effect.
func (s *Server) addOutage(o config.Outage) (string, error) {
	if err := o.Check(s.clientExists); err != nil {
		return "", err
	}
	return s.outages.add(o, false), nil
}

// clientExists reports whether a client with that ID is stored.
func (s *Server) clientExists(id string) bool {
	c, err := s.store.Client(id)
	return err == nil && c != nil
}

// add puts o into effect and returns its new ID.
func (l *outageList) add(o config.Outage, configured bool) string {
	a := &activeOutage{ID: randomUUID(), Outage: o, Remaining: -1, Configured: configured}
	a.Endpoints = slices.Clone(o.Endpoints)
	if o.Count != nil {
		a.Remaining = *o.Count
	}
	l.mu.Lock()
	l.list = append(l.list, a)
	l.mu.Unlock()
	return a.ID
}

// removeOutage ends the outage with that ID and reports whether there was one.
func (s *Server) removeOutage(id string) bool {
	l := &s.outages
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, a := range l.list {
		if a.ID == id {
			l.list = slices.Delete(l.list, i, i+1)
			return true
		}
	}
	return false
}

// take chooses the outage that applies to a request of role naming client
// ("" for none) and uses up one of its requests, all under the lock, so
// concurrent requests never use more than its count. An outage limited to
// the client wins over one that is not; otherwise the first added wins.
func (l *outageList) take(role, client string) (activeOutage, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	pick := -1
	for i, a := range l.list {
		if !slices.Contains(a.Endpoints, role) {
			continue
		}
		if a.ClientID != "" && a.ClientID == client {
			pick = i
			break
		}
		if a.ClientID == "" && pick < 0 {
			pick = i
		}
	}
	if pick < 0 {
		return activeOutage{}, false
	}
	a := l.list[pick]
	if a.Remaining > 0 {
		a.Remaining--
		if a.Remaining == 0 {
			l.list = slices.Delete(l.list, pick, pick+1)
		}
	}
	return *a, true
}

// outageWrap answers requests of role as the rate limits (ratelimit.go) and
// the outage in effect say, and passes them to h when neither stops them.
func (s *Server) outageWrap(role string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Rate limits first: a refused request uses up no outage.
		if s.rateLimit(w, r, role) {
			return
		}
		client := ""
		if s.outages.clientLimited(role) {
			client = s.requestClient(r)
		}
		o, ok := s.outages.take(role, client)
		if !ok {
			h(w, r)
			return
		}
		s.log.WarnContext(r.Context(), "outage", "id", o.ID, "role", role, "mode", o.Mode, "client", o.ClientID, "path", r.URL.Path)
		s.event(r.Context(), evOutage, "", client, map[string]any{"endpoint": role, "mode": o.Mode, "outage": o.ID})
		switch o.Mode {
		case config.OutageDelay:
			t := time.NewTimer(time.Duration(o.DelayMS) * time.Millisecond)
			defer t.Stop()
			select {
			case <-t.C:
				h(w, r)
			case <-r.Context().Done():
			case <-s.stopping:
				panic(http.ErrAbortHandler)
			}
		case config.OutageDrop:
			panic(http.ErrAbortHandler)
		case config.OutageHang:
			t := time.NewTimer(maxHang)
			defer t.Stop()
			select {
			case <-t.C:
			case <-r.Context().Done():
			case <-s.stopping:
			}
			panic(http.ErrAbortHandler)
		case config.OutageStatus:
			if o.RetryAfter != nil {
				w.Header().Set("Retry-After", strconv.Itoa(*o.RetryAfter))
			}
			code := "server_error"
			if o.Status == http.StatusServiceUnavailable {
				code = "temporarily_unavailable"
			}
			writeJSON(w, o.Status, map[string]string{"error": code})
		case config.OutageGarbage:
			rec := &recordedAnswer{header: http.Header{}, status: http.StatusOK}
			h(rec, r)
			for k, v := range rec.header {
				w.Header()[k] = v
			}
			half := rec.body.Len() / 2
			w.Header().Set("Content-Length", strconv.Itoa(half))
			w.WriteHeader(rec.status)
			w.Write(rec.body.Bytes()[:half])
		default:
			h(w, r)
		}
	}
}

// listOutages returns copies of the outages in effect, in the order added.
func (s *Server) listOutages() []activeOutage {
	l := &s.outages
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]activeOutage, 0, len(l.list))
	for _, a := range l.list {
		out = append(out, *a)
	}
	return out
}

// recordedAnswer keeps a handler's answer, for the garbage mode to cut off.
type recordedAnswer struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (a *recordedAnswer) Header() http.Header { return a.header }

func (a *recordedAnswer) WriteHeader(status int) {
	if !a.wroteHeader {
		a.status, a.wroteHeader = status, true
	}
}

func (a *recordedAnswer) Write(b []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(b)
}

// clientLimited reports whether an outage limited to a client covers role,
// so only then is a request's client looked up.
func (l *outageList) clientLimited(role string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.list, func(a *activeOutage) bool {
		return a.ClientID != "" && slices.Contains(a.Endpoints, role)
	})
}

// requestClient returns the client a request names, without authenticating
// anything: it only chooses which outage applies. It is the user of Basic
// authentication, else client_id of a form or JSON body (which is put back
// for the handler), else the client of the bearer token (an opaque token's
// grant, or a JWT's client_id or azp, read without verifying it).
func (s *Server) requestClient(r *http.Request) string {
	if user, _, ok := r.BasicAuth(); ok {
		if id, err := url.QueryUnescape(user); err == nil {
			return id
		}
		return user
	}
	tok := bearerToken(r)
	if r.Body != nil && r.Method == http.MethodPost {
		b, err := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		if err == nil {
			var fields map[string]any
			if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "application/json" {
				json.Unmarshal(b, &fields)
			} else if q, err := url.ParseQuery(string(b)); err == nil {
				fields = map[string]any{"client_id": q.Get("client_id"), "access_token": q.Get("access_token")}
			}
			if id, _ := fields["client_id"].(string); id != "" {
				return id
			}
			if tok == "" {
				tok, _ = fields["access_token"].(string)
			}
		}
	}
	if tok == "" {
		return ""
	}
	if g, ok := s.opaque.get(tok); ok {
		return g.ClientID
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		ClientID string `json:"client_id"`
		AZP      string `json:"azp"`
	}
	json.Unmarshal(payload, &claims)
	if claims.ClientID != "" {
		return claims.ClientID
	}
	return claims.AZP
}

// handleTestOutageAdd is POST /test/outages: puts an outage into effect.
func (s *Server) handleTestOutageAdd(w http.ResponseWriter, r *http.Request) {
	var o config.Outage
	if !decodeTestBody(w, r, &o, false) {
		return
	}
	id, err := s.addOutage(o)
	if err != nil {
		testAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	for _, a := range s.listOutages() {
		if a.ID == id {
			writeJSON(w, http.StatusCreated, a)
			return
		}
	}
	// Used up already by a request in between: report it as added.
	writeJSON(w, http.StatusCreated, activeOutage{ID: id, Outage: o})
}

// handleTestOutageList is GET /test/outages.
func (s *Server) handleTestOutageList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.listOutages())
}

// handleTestOutageDelete is DELETE /test/outages/{id}.
func (s *Server) handleTestOutageDelete(w http.ResponseWriter, r *http.Request) {
	if !s.removeOutage(r.PathValue("id")) {
		testAPIError(w, http.StatusNotFound, "no outage with that id")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestOutageClear is DELETE /test/outages: ends every outage.
func (s *Server) handleTestOutageClear(w http.ResponseWriter, r *http.Request) {
	s.clearOutages()
	w.WriteHeader(http.StatusNoContent)
}

// clearOutages ends every outage.
func (s *Server) clearOutages() {
	s.outages.mu.Lock()
	s.outages.list = nil
	s.outages.mu.Unlock()
}

// resetOutages makes the configured outages the only ones in effect, with
// new IDs and their full counts: at start and on /test/reset. They were
// checked when the configuration was loaded.
func (s *Server) resetOutages() {
	s.clearOutages()
	for _, o := range s.cfg.Outages {
		id := s.outages.add(o, true)
		s.log.Info("configured outage", "id", id, "endpoints", o.Endpoints, "mode", o.Mode, "client", o.ClientID)
	}
}
