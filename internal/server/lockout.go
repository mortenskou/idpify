package server

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Account lockout (config.Lockout): after the configured number of wrong
// passwords in a row an account is locked for the configured duration, as
// hosted providers do. The sign-in page, the password grant and the
// Firebase toolkit check passwords through checkPassword. The state is in
// memory, cleared by /test/reset and a restart.

type lockEntry struct {
	failures int
	until    time.Time
	// lockouts counts the lockouts since the last success, for
	// lockout.max_duration.
	lockouts int
}

// lockoutLength is how long the n-th lockout since the last success
// lasts: duration, doubled for each earlier one up to max_duration.
func lockoutLength(lo *config.Lockout, n int) time.Duration {
	d, maxd := lo.Duration.Duration, lo.MaxDuration.Duration
	if maxd == 0 {
		return d
	}
	for i := 1; i < n && d < maxd; i++ {
		d *= 2
	}
	return min(d, maxd)
}

type lockoutState struct {
	mu sync.Mutex
	m  map[string]*lockEntry
	// settings are the lockout settings in force, nil for none: the
	// configured block, from the start and /test/reset, or those the test
	// API set.
	settings *config.Lockout
}

// current is the settings in force, nil for none.
func (l *lockoutState) current() *config.Lockout {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.settings
}

// set puts lo in force. Without lockout (nil) no account is counted or
// locked, so the counts and locks are cleared; otherwise they are kept.
func (l *lockoutState) set(lo *config.Lockout) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settings = lo
	if lo == nil {
		l.m = nil
	}
}

// lockedFor is how much longer userID is locked at now (0 for not locked).
func (l *lockoutState) lockedFor(userID string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.m[userID]; e != nil && now.Before(e.until) {
		return e.until.Sub(now)
	}
	return 0
}

func (l *lockoutState) clear() {
	l.mu.Lock()
	l.m = nil
	l.mu.Unlock()
}

// unlock sets userID's count to zero and ends any lockout.
func (l *lockoutState) unlock(userID string) {
	l.mu.Lock()
	delete(l.m, userID)
	l.mu.Unlock()
}

// checkPassword checks pw for u, which exists, at the cost of one hash
// whatever the answer (hashCheck). With lockout configured it
// refuses a locked account before looking at the password (lockedFor > 0),
// counts a wrong password and locks the account at the threshold, and
// resets the count on success. A success is recorded only if the account
// was not locked meanwhile, so a check that raced a lockout fails.
func (s *Server) checkPassword(u *store.User, pw string) (ok bool, lockedFor time.Duration) {
	lo := s.lockout.current()
	if lo == nil {
		return s.hashCheck(u.PasswordHash, pw), 0
	}
	if d := s.lockout.lockedFor(u.ID, s.now()); d > 0 {
		// The same cost as any other check, so a locked account cannot be
		// told apart by time.
		s.dummyCheck()
		return false, d
	}
	ok = s.hashCheck(u.PasswordHash, pw)
	now := s.now()
	l := &s.lockout
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[u.ID]
	if e != nil && now.Before(e.until) {
		return false, e.until.Sub(now)
	}
	if ok {
		delete(l.m, u.ID)
		return true, 0
	}
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	if e == nil {
		e = &lockEntry{}
		l.m[u.ID] = e
	}
	e.failures++
	if e.failures >= lo.Attempts {
		e.lockouts++
		e.until = now.Add(lockoutLength(lo, e.lockouts))
		s.log.Warn("account locked", "user", u.Username, "failures", e.failures, "until", e.until.UTC().Format(time.RFC3339))
	}
	return false, 0
}

// waitSeconds is d in whole seconds, rounded up, at least 1.
func waitSeconds(d time.Duration) int {
	return max(1, int((d+time.Second-1)/time.Second))
}

// lockedPageText is the sign-in page's message for a locked account, or ""
// when the profile hides lockouts (the wrong-password message is shown).
func (s *Server) lockedPageText(d time.Duration) string {
	switch {
	case s.prof.hideLockout:
		return ""
	case s.prof.lockedPage != "":
		return s.prof.lockedPage
	}
	return fmt.Sprintf("This account is locked after too many failed sign-ins. Try again in %d seconds.", waitSeconds(d))
}

// lockedGrantError answers a password grant for a locked account.
func (s *Server) lockedGrantError(w http.ResponseWriter, r *http.Request, d time.Duration) {
	if s.prof.hideLockout {
		tokenError(w, oauthError{400, "invalid_grant", "incorrect username or password"})
		return
	}
	if f := s.prof.lockedGrant; f != nil && f(s, w, r) {
		return
	}
	tokenError(w, oauthError{400, "invalid_grant", fmt.Sprintf("the account is locked after too many failed sign-ins; try again in %d seconds", waitSeconds(d))})
}

// aadstsLocked is Entra's IdsLocked.
const aadstsLocked = 50053

// entraLockedGrant answers at the tenant token paths in Entra's shape.
func entraLockedGrant(s *Server, w http.ResponseWriter, r *http.Request) bool {
	if !s.onProviderSurface(r) {
		return false
	}
	entraError(s, w, oauthError{400, "invalid_grant", "The account is locked because the user tried to sign in too many times with an incorrect user ID or password."}, aadstsLocked)
	return true
}

// auth0Blocked is Auth0's brute-force protection message.
const auth0Blocked = "Your account has been blocked after multiple consecutive login attempts."

func auth0LockedGrant(s *Server, w http.ResponseWriter, r *http.Request) bool {
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_attempts", "error_description": auth0Blocked})
	return true
}

// handleTestUserUnlock is POST /test/users/{username}/unlock.
func (s *Server) handleTestUserUnlock(w http.ResponseWriter, r *http.Request) {
	if !decodeTestBody(w, r, &struct{}{}, true) {
		return
	}
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	s.lockout.unlock(u.ID)
	w.WriteHeader(http.StatusNoContent)
}

// handleAdminUserUnlock is the user page's Unlock.
func (s *Server) handleAdminUserUnlock(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	if _, err := s.store.User(id); err != nil {
		s.storeError(w, r, err, "No such user.")
		return
	}
	s.lockout.unlock(id)
	s.log.InfoContext(r.Context(), "account unlocked", "user", id, "by", admin.Username)
	redirectMsg(w, r, "/admin/users/"+id, "unlocked")
}
