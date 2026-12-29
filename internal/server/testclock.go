package server

import (
	"fmt"
	"net/http"
	"time"
)

// The test clock: the test API moves the server's clock forward
// (clockOffset, added by now), so what IdPify holds expires and what it
// writes carries the moved time. JWTs that apps make with their own clock
// are checked with realNow.

// maxClockOffset bounds a move, so time arithmetic stays far from
// overflow.
const maxClockOffset = 87600 * time.Hour

// realNow is the server's clock without the test clock's move: the base
// clock that setClock replaces in tests, else time.Now. Checks of times
// an app wrote (client assertions, request objects, DPoP proofs, software
// statements) use it.
func (s *Server) realNow() time.Time {
	if f := s.clock.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
}

// clockAnswer is the test API's answer about the clock.
func (s *Server) clockAnswer() map[string]any {
	off := time.Duration(s.clockOffset.Load())
	return map[string]any{"now": s.now().UTC().Format(time.RFC3339Nano), "offset": off.String(), "offset_seconds": int64(off / time.Second)}
}

// handleTestClockGet is GET /test/clock.
func (s *Server) handleTestClockGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.clockAnswer())
}

// handleTestClockAdvance is POST /test/clock: {"advance": "<duration>"}
// moves the clock forward, adding to earlier moves.
func (s *Server) handleTestClockAdvance(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Advance *string `json:"advance"`
	}
	if !decodeTestBody(w, r, &body, false) {
		return
	}
	if body.Advance == nil {
		testAPIError(w, http.StatusBadRequest, `advance is required, a duration such as "1h" or "90m"`)
		return
	}
	d, err := time.ParseDuration(*body.Advance)
	if err != nil || d <= 0 {
		testAPIError(w, http.StatusBadRequest, fmt.Sprintf("advance must be a positive duration such as \"1h\" or \"90m\", not %q", *body.Advance))
		return
	}
	for {
		old := s.clockOffset.Load()
		next := time.Duration(old) + d
		if d > maxClockOffset || next > maxClockOffset {
			testAPIError(w, http.StatusBadRequest, fmt.Sprintf("the clock can move at most %s in all; it is moved %s", maxClockOffset, time.Duration(old)))
			return
		}
		if s.clockOffset.CompareAndSwap(old, int64(next)) {
			s.log.InfoContext(r.Context(), "test API moved the clock", "advance", d.String(), "offset", next.String())
			break
		}
	}
	// Provisioning cycles and retries that became due run before the
	// answer, so a test sees them done.
	s.cycleTick()
	writeJSON(w, http.StatusOK, s.clockAnswer())
}

// handleTestClockReset is DELETE /test/clock: back to real time.
func (s *Server) handleTestClockReset(w http.ResponseWriter, r *http.Request) {
	s.resetClock()
	w.WriteHeader(http.StatusNoContent)
}

// resetClock returns the clock to real time.
func (s *Server) resetClock() {
	if s.clockOffset.Swap(0) != 0 {
		s.log.Info("test API returned the clock to real time")
	}
}
