package server

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Rate limits refuse requests over a number per window (config.RateLimit),
// so apps can be tested against a provider that answers 429. Like outages
// they are set through the test API, the admin page or the configuration
// file, live in memory, and are checked in outageWrap, before outages.
// Requests are counted per client the request names (requestClient), in
// windows aligned to the clock (s.now().Truncate(window)).

// activeRateLimit is a rate limit in effect.
type activeRateLimit struct {
	ID string `json:"id"`
	config.RateLimit
	Configured bool `json:"configured"`
}

// rateEntry is a rate limit with its counts: per client, the window's start
// and the requests counted in it.
type rateEntry struct {
	activeRateLimit
	counts map[string]*rateCount
}

type rateCount struct {
	start time.Time
	n     int
}

// rateLimitList is the rate limits in effect, in the order added.
type rateLimitList struct {
	mu   sync.Mutex
	list []*rateEntry
}

// rateResult is what the rate limits say about one request: whether any
// matched, whether it is refused, and the numbers for the headers.
type rateResult struct {
	matched, refused bool
	limit, remaining int
	reset            time.Time
	window           time.Duration
}

// addRateLimit checks r against the stored clients and puts it into effect.
func (s *Server) addRateLimit(r config.RateLimit) (string, error) {
	if err := r.Check(s.clientExists); err != nil {
		return "", err
	}
	return s.rates.add(r, false), nil
}

func (l *rateLimitList) add(r config.RateLimit, configured bool) string {
	r.Endpoints = slices.Clone(r.Endpoints)
	e := &rateEntry{activeRateLimit: activeRateLimit{ID: randomUUID(), RateLimit: r, Configured: configured}, counts: map[string]*rateCount{}}
	l.mu.Lock()
	l.list = append(l.list, e)
	l.mu.Unlock()
	return e.ID
}

// covers reports whether any rate limit names role, so only then is the
// request's client looked up.
func (l *rateLimitList) covers(role string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.list, func(e *rateEntry) bool { return slices.Contains(e.Endpoints, role) })
}

// take counts a request of role from client at now against every matching
// limit, unless one of them is used up; all under the lock, so concurrent
// requests never get past a limit.
func (l *rateLimitList) take(role, client string, now time.Time) rateResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	var match []*rateEntry
	var counts []*rateCount
	for _, e := range l.list {
		if !slices.Contains(e.Endpoints, role) || e.ClientID != "" && e.ClientID != client {
			continue
		}
		start := now.Truncate(e.Window.Duration)
		c := e.counts[client]
		if c == nil || !c.start.Equal(start) {
			c = &rateCount{start: start}
			e.counts[client] = c
		}
		match, counts = append(match, e), append(counts, c)
	}
	var res rateResult
	if len(match) == 0 {
		return res
	}
	res.matched = true
	// Used up: the one whose window ends last decides when to come back.
	for i, e := range match {
		if counts[i].n >= e.Limit {
			end := counts[i].start.Add(e.Window.Duration)
			if !res.refused || end.After(res.reset) {
				res.refused, res.limit, res.remaining, res.reset, res.window = true, e.Limit, 0, end, e.Window.Duration
			}
		}
	}
	if res.refused {
		return res
	}
	// Counted: the headers describe the limit with the fewest left.
	for i, e := range match {
		counts[i].n++
		left := e.Limit - counts[i].n
		if i == 0 || left < res.remaining {
			res.limit, res.remaining, res.reset, res.window = e.Limit, left, counts[i].start.Add(e.Window.Duration), e.Window.Duration
		}
	}
	return res
}

// rateLimit applies the rate limits of role to a request: it reports true
// when the request was refused with 429, and otherwise adds the profile's
// rate limit headers, if any, for the handler's answer.
func (s *Server) rateLimit(w http.ResponseWriter, r *http.Request, role string) bool {
	if !s.rates.covers(role) {
		return false
	}
	now := s.now()
	res := s.rates.take(role, s.requestClient(r), now)
	if !res.matched {
		return false
	}
	if p := s.prof.rateLimitHeaders; p != "" {
		h := w.Header()
		h[p+"Limit"] = []string{strconv.Itoa(res.limit)}
		h[p+"Remaining"] = []string{strconv.Itoa(res.remaining)}
		h[p+"Reset"] = []string{strconv.FormatInt(res.reset.Unix(), 10)}
	}
	if !res.refused {
		return false
	}
	wait := max(1, int((res.reset.Sub(now)+time.Second-1)/time.Second))
	w.Header().Set("Retry-After", strconv.Itoa(wait))
	desc := fmt.Sprintf("rate limit of %d requests per %s reached; retry after %d seconds", res.limit, shortDuration(res.window), wait)
	s.log.WarnContext(r.Context(), "rate limited", "role", role, "path", r.URL.Path, "limit", res.limit, "window", res.window.String())
	if f := s.prof.rateLimitBody; f != nil {
		f(w, desc)
		return true
	}
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "temporarily_unavailable", "error_description": desc})
	return true
}

// oktaRateLimitBody is Okta's answer to a request over a rate limit.
func oktaRateLimitBody(w http.ResponseWriter, _ string) {
	writeJSON(w, http.StatusTooManyRequests, map[string]any{
		"errorCode":    "E0000047",
		"errorSummary": "API call exceeded rate limit due to too many requests.",
		"errorLink":    "E0000047",
		"errorId":      "oae" + store.RandomToken(16),
		"errorCauses":  []any{},
	})
}

// listRateLimits returns the rate limits in effect, in the order added.
func (s *Server) listRateLimits() []activeRateLimit {
	l := &s.rates
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]activeRateLimit, 0, len(l.list))
	for _, e := range l.list {
		out = append(out, e.activeRateLimit)
	}
	return out
}

// removeRateLimit removes the rate limit with that ID and reports whether
// there was one.
func (s *Server) removeRateLimit(id string) bool {
	l := &s.rates
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, e := range l.list {
		if e.ID == id {
			l.list = slices.Delete(l.list, i, i+1)
			return true
		}
	}
	return false
}

func (s *Server) clearRateLimits() {
	s.rates.mu.Lock()
	s.rates.list = nil
	s.rates.mu.Unlock()
}

// resetRateLimits makes the configured rate limits the only ones, with no
// requests counted: at start and on /test/reset.
func (s *Server) resetRateLimits() {
	s.clearRateLimits()
	for _, r := range s.cfg.RateLimits {
		id := s.rates.add(r, true)
		s.log.Info("configured rate limit", "id", id, "endpoints", r.Endpoints, "limit", r.Limit, "window", r.Window.String(), "client", r.ClientID)
	}
}

// handleTestRateLimitAdd is POST /test/rate-limits.
func (s *Server) handleTestRateLimitAdd(w http.ResponseWriter, r *http.Request) {
	var rl config.RateLimit
	if !decodeTestBody(w, r, &rl, false) {
		return
	}
	id, err := s.addRateLimit(rl)
	if err != nil {
		testAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, activeRateLimit{ID: id, RateLimit: rl})
}

// handleTestRateLimitList is GET /test/rate-limits.
func (s *Server) handleTestRateLimitList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.listRateLimits())
}

// handleTestRateLimitDelete is DELETE /test/rate-limits/{id}.
func (s *Server) handleTestRateLimitDelete(w http.ResponseWriter, r *http.Request) {
	if !s.removeRateLimit(r.PathValue("id")) {
		testAPIError(w, http.StatusNotFound, "no rate limit with that id")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTestRateLimitClear is DELETE /test/rate-limits.
func (s *Server) handleTestRateLimitClear(w http.ResponseWriter, r *http.Request) {
	s.clearRateLimits()
	w.WriteHeader(http.StatusNoContent)
}
