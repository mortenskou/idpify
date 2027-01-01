package server

// The test API's event feed (only with test_mode.api_key): IdPify records
// what it does that a test may wait for (sign-ins, tokens, logout
// deliveries, SAML logout requests, CIBA requests, provisioning requests,
// outages) in a bounded buffer, and GET /test/events lists them.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event types.
const (
	evSignIn       = "sign_in"
	evTokenIssued  = "token_issued"
	evLogoutToken  = "logout_token_sent"
	evSAMLLogout   = "saml_logout_sent"
	evCIBARequest  = "ciba_request"
	evProvisioning = "provisioning_request"
	evOutage       = "outage_used"
)

// defaultEventCap is how many events the buffer holds.
const defaultEventCap = 1000

// event is one recorded event. It never holds a secret, token or code.
type event struct {
	ID        int64          `json:"id"`
	Time      string         `json:"time"`
	Type      string         `json:"type"`
	User      string         `json:"user,omitempty"`
	Client    string         `json:"client,omitempty"`
	RequestID string         `json:"request_id,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// eventLog is the buffer: the newest cap events, IDs that never restart,
// and a channel closed (and replaced) on every record, for waiters.
type eventLog struct {
	mu      sync.Mutex
	cap     int
	events  []event
	next    int64
	changed chan struct{}
}

func newEventLog() *eventLog {
	return &eventLog{cap: defaultEventCap, next: 1, changed: make(chan struct{})}
}

// event records an event of the request whose context ctx is; without a
// test API it does nothing.
func (s *Server) event(ctx context.Context, typ, user, client string, detail map[string]any) {
	l := s.events
	if l == nil {
		return
	}
	ev := event{Time: s.now().UTC().Format("2006-01-02T15:04:05.000Z07:00"), Type: typ, User: user, Client: client, Detail: detail}
	if rl := reqLogOf(ctx); rl != nil {
		ev.RequestID = rl.ID
	}
	l.mu.Lock()
	ev.ID = l.next
	l.next++
	l.events = append(l.events, ev)
	if len(l.events) > l.cap {
		l.events = append(l.events[:0:0], l.events[len(l.events)-l.cap:]...)
	}
	close(l.changed)
	l.changed = make(chan struct{})
	l.mu.Unlock()
}

// username is the user's username for an event, "" when unknown.
func (s *Server) username(userID string) string {
	if u, err := s.store.User(userID); err == nil {
		return u.Username
	}
	return ""
}

// clear empties the buffer; IDs go on.
// clear empties the buffer; a nil log (no test API key) has nothing to
// clear, as a snapshot's restore can run without one.
func (l *eventLog) clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.events = nil
	l.mu.Unlock()
}

// eventTypes are the known types, in the order the docs list them.
var eventTypes = []string{evSignIn, evTokenIssued, evLogoutToken, evSAMLLogout, evCIBARequest, evProvisioning, evOutage}

// maxEventWait is the longest wait a long poll may ask for.
const maxEventWait = 60 * time.Second

// eventQuery is what a request asks for: events after an ID that match
// the filters.
type eventQuery struct {
	after        int64
	types        []string
	user, client string
	wait         time.Duration
}

func (q eventQuery) matches(ev event) bool {
	return ev.ID > q.after && (len(q.types) == 0 || slices.Contains(q.types, ev.Type)) &&
		(q.user == "" || ev.User == q.user) && (q.client == "" || ev.Client == q.client)
}

// parseEventQuery reads after (or lastID, the stream's Last-Event-ID),
// type, user, client and, when waits, wait.
func parseEventQuery(r *http.Request, lastID string, waits bool) (eventQuery, string) {
	v := r.URL.Query()
	var q eventQuery
	if a := cmp.Or(lastID, v.Get("after")); a != "" {
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil || n < 0 {
			return q, "after must be an event ID: a whole number of 0 or more"
		}
		q.after = n
	}
	if t := v.Get("type"); t != "" {
		for _, typ := range strings.Split(t, ",") {
			if !slices.Contains(eventTypes, typ) {
				return q, fmt.Sprintf("type %q is not one of: %s", typ, strings.Join(eventTypes, ", "))
			}
			q.types = append(q.types, typ)
		}
	}
	q.user, q.client = v.Get("user"), v.Get("client")
	if w := v.Get("wait"); w != "" && waits {
		d, err := time.ParseDuration(w)
		if err != nil || d < 0 || d > maxEventWait {
			return q, "wait must be a duration from 0s to 60s, such as 10s"
		}
		q.wait = d
	}
	return q, ""
}

// take returns the matching events, the next ID to ask after, whether
// events after q.after have left the buffer, and the channel that is
// closed on the next record.
func (l *eventLog) take(q eventQuery) (out []event, next int64, missed bool, changed <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out = []event{}
	for _, ev := range l.events {
		if q.matches(ev) {
			out = append(out, ev)
		}
	}
	next = max(q.after, l.next-1)
	if len(out) > 0 {
		next = out[len(out)-1].ID
	}
	oldest := l.next
	if len(l.events) > 0 {
		oldest = l.events[0].ID
	}
	return out, next, q.after < oldest-1 && q.after < l.next-1, l.changed
}

func (s *Server) handleTestEvents(w http.ResponseWriter, r *http.Request) {
	q, msg := parseEventQuery(r, "", true)
	if msg != "" {
		tokenError(w, oauthError{400, "invalid_request", msg})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(q.wait + 10*time.Second))
	timer := time.NewTimer(q.wait)
	defer timer.Stop()
	for {
		out, next, missed, changed := s.events.take(q)
		done := len(out) > 0 || q.wait == 0
		if !done {
			select {
			case <-changed:
				continue
			case <-timer.C:
				done = true
			case <-s.stopping:
				done = true
			case <-r.Context().Done():
				return
			}
			out, next, missed, _ = s.events.take(q)
		}
		ans := map[string]any{"events": out, "next": next}
		if missed {
			ans["missed"] = true
		}
		writeJSON(w, http.StatusOK, ans)
		return
	}
}

// keepAlive is how often an idle stream gets a comment.
const keepAlive = 15 * time.Second

// handleTestEventStream sends the matching events as Server-Sent Events,
// from Last-Event-ID or after on, until the client goes away or the
// server stops.
func (s *Server) handleTestEventStream(w http.ResponseWriter, r *http.Request) {
	q, msg := parseEventQuery(r, r.Header.Get("Last-Event-ID"), false)
	if msg != "" {
		tokenError(w, oauthError{400, "invalid_request", msg})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	first := true
	tick := time.NewTicker(keepAlive)
	defer tick.Stop()
	for {
		out, next, missed, changed := s.events.take(q)
		if first && missed {
			fmt.Fprintf(w, "event: missed\ndata: {}\n\n")
		}
		first = false
		for _, ev := range out {
			data, _ := json.Marshal(ev)
			fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, data)
		}
		q.after = next
		if err := rc.Flush(); err != nil {
			return
		}
		select {
		case <-changed:
		case <-tick.C:
			fmt.Fprint(w, ": keep-alive\n\n")
		case <-s.stopping:
			return
		case <-r.Context().Done():
			return
		}
	}
}
