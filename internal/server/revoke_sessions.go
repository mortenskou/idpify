package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"

	"github.com/mortenskou/idpify/internal/store"
)

// Revoking all of a user's sessions: the administrator's "Revoke all
// sessions", the account page's "Sign out everywhere" and the test API's
// POST /test/users/{username}/revoke-sessions. Like Entra's
// revokeSignInSessions, Okta's "Clear user sessions" with oauthTokens,
// Auth0's session and refresh token deletion, and Google's sign-out with
// token deletion: every session ends and every refresh token is revoked for
// good, under every profile. Opaque access tokens are dropped; JWT access
// and ID tokens stay valid until they expire.

// revokeResult is what one revocation changed, and who was told: client
// names over the back channel, SAML entity IDs over SOAP.
type revokeResult struct {
	Sessions, RefreshTokens, AccessTokens int
	Backchannel, SOAP                     recipients
}

// recipients lists who confirmed a logout and who did not, each sorted and
// without repeats; never nil, so the test API answers empty arrays.
type recipients struct {
	Confirmed   []string `json:"confirmed"`
	Unconfirmed []string `json:"unconfirmed"`
}

func (r *recipients) add(done, failed []string) {
	r.Confirmed = sortedSet(append(r.Confirmed, done...))
	r.Unconfirmed = sortedSet(append(r.Unconfirmed, failed...))
}

func sortedSet(v []string) []string {
	out := slices.Clone(v)
	if out == nil {
		out = []string{}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// unconfirmed reports whether a client or SAML provider did not confirm.
func (r revokeResult) unconfirmed() bool {
	return len(r.Backchannel.Unconfirmed) > 0 || len(r.SOAP.Unconfirmed) > 0
}

// revokeAllSessions revokes every refresh grant of the user (UserRevoked,
// kept so a refresh can say why), drops their opaque access tokens, ends
// their unredeemed codes and approved device codes and CIBA requests,
// records the time so no access token from before it can be exchanged
// (SessionsRevokedAt), and takes every session of the user, all under
// issuing, so a token request or authorization response in flight
// finishes before it or sees what it did. It then notifies each session's
// clients and SOAP providers (endSessionNotify), all sessions in parallel.
// Only what this call changed is counted.
func (s *Server) revokeAllSessions(ctx context.Context, userID string) revokeResult {
	res := revokeResult{Backchannel: recipients{[]string{}, []string{}}, SOAP: recipients{[]string{}, []string{}}}
	var rts, ats, ids []string
	s.issuing.Lock()
	s.refresh.each(func(k string, g *refreshGrant) {
		if g.UserID == userID && !g.UserRevoked {
			rts = append(rts, k)
		}
	})
	s.opaque.each(func(k string, g *opaqueGrant) {
		if g.UserID == userID {
			ats = append(ats, k)
		}
	})
	s.sessions.each(func(k string, x *Session) {
		if x.UserID == userID {
			ids = append(ids, k)
		}
	})
	for _, k := range rts {
		marked := false
		s.refresh.update(k, func(g *refreshGrant) {
			if !g.UserRevoked {
				g.UserRevoked, marked = true, true
			}
		})
		if marked {
			res.RefreshTokens++
		}
	}
	for _, k := range ats {
		if _, ok := s.opaque.take(k); ok {
			res.AccessTokens++
		}
	}
	s.endApprovedLocked(userID, "")
	s.endUserFlows(userID)
	if _, err := s.store.UpdateUser(userID, func(x *store.User) error { x.SessionsRevokedAt = s.now().UTC(); return nil }); err != nil {
		s.log.WarnContext(ctx, "revoking sessions: could not record the time", "err", err)
	}
	var ended []*Session
	for _, k := range ids {
		if sess, ok := s.sessions.take(k); ok {
			ended = append(ended, sess)
		}
	}
	s.issuing.Unlock()
	var wg sync.WaitGroup
	var mu sync.Mutex
	res.Sessions = len(ended)
	for _, sess := range ended {
		wg.Go(func() {
			bc, soap := s.endSessionNotify(ctx, sess)
			mu.Lock()
			defer mu.Unlock()
			res.Backchannel.add(bc.Confirmed, bc.Unconfirmed)
			res.SOAP.add(soap.Confirmed, soap.Unconfirmed)
		})
	}
	wg.Wait()
	return res
}

// handleTestUserRevokeSessions is POST /test/users/{username}/revoke-sessions.
// The body is empty or {}; the configured admin is allowed, as revoking
// changes no configured value.
func (s *Server) handleTestUserRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if !decodeTestBody(w, r, &struct{}{}, true) {
		return
	}
	u, err := s.store.UserByUsername(r.PathValue("username"))
	if err != nil {
		userStoreError(w, store.ErrNotFound)
		return
	}
	res := s.revokeAllSessions(r.Context(), u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username,
		"sessions": res.Sessions, "refresh_tokens": res.RefreshTokens, "access_tokens": res.AccessTokens,
		"backchannel": res.Backchannel, "soap": res.SOAP,
	})
}

// handleAdminUserRevokeSessions is the user page's "Revoke all sessions".
// An administrator revoking their own user is signed out too, and gets the
// signed-out page.
func (s *Server) handleAdminUserRevokeSessions(w http.ResponseWriter, r *http.Request, sess *Session, admin *store.User) {
	id := r.PathValue("id")
	if _, err := s.store.User(id); err != nil {
		s.storeError(w, r, err, "No such user.")
		return
	}
	res := s.revokeAllSessions(r.Context(), id)
	if id == admin.ID {
		s.signedOutEverywhere(w)
		return
	}
	msg := "sessions-revoked"
	if res.unconfirmed() {
		msg = "sessions-revoked-unconfirmed"
	}
	http.Redirect(w, r, fmt.Sprintf("/admin/users/%s?msg=%s&sessions=%d&refresh=%d&access=%d",
		url.PathEscape(id), msg, res.Sessions, res.RefreshTokens, res.AccessTokens), http.StatusSeeOther)
}

// signedOutEverywhere answers the browser whose own session a revocation
// of all sessions ended: the signed-out page, and the cookie cleared.
func (s *Server) signedOutEverywhere(w http.ResponseWriter) {
	s.setCookie(w, sessionCookie, "", -1)
	s.render(w, http.StatusOK, "logged_out", page{Title: "Signed out",
		Flash: "You were signed out everywhere. Apps must ask you to sign in again."})
}

// revokedMessage is the user page's message after "Revoke all sessions",
// with the counts from the query when all three are non-negative integers
// (nothing else from the query reaches the page). ok is false for another
// msg.
func revokedMessage(q map[string][]string) (text string, warn, ok bool) {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	switch get("msg") {
	case "sessions-revoked":
	case "sessions-revoked-unconfirmed":
		warn = true
	default:
		return "", false, false
	}
	text = "Sessions revoked"
	var n [3]int
	counted := true
	for i, k := range []string{"sessions", "refresh", "access"} {
		v, err := strconv.Atoi(get(k))
		if err != nil || v < 0 {
			counted = false
			break
		}
		n[i] = v
	}
	if counted {
		text = fmt.Sprintf("Ended %s, revoked %s and %s", plural(n[0], "session"), plural(n[1], "refresh token"), plural(n[2], "access token"))
	}
	if warn {
		return text + ", but an app or SAML provider did not confirm the logout. The log says why.", true, true
	}
	return text + ".", false, true
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// handleAccountSignOutEverywhere is the account page's "Sign out
// everywhere": the administrator's revocation for the signed-in user, this
// browser's session included (Entra's POST /me/revokeSignInSessions). A
// user with a second factor needs a session that used it, like the other
// security actions of the account page; a single-factor session goes
// through the second-factor step, back to /account, and nothing ends.
func (s *Server) handleAccountSignOutEverywhere(w http.ResponseWriter, r *http.Request, sess *Session, u *store.User) {
	if s.factorStepUp(w, r, sess, u, "/account") {
		return
	}
	s.revokeAllSessions(r.Context(), u.ID)
	s.signedOutEverywhere(w)
}

// endPasswordSessions ends every session of the user but keep (the
// session that changed its own password; "" for none) after a password
// change, and tells each one's clients and SOAP providers
// (endSessionNotify), so whoever signed in with the old password is
// signed out. Refresh tokens follow the profile's rule
// (revokeOnPasswordChange).
func (s *Server) endPasswordSessions(ctx context.Context, userID, keep string) {
	s.endUserFlows(userID)
	var ids []string
	s.sessions.each(func(k string, x *Session) {
		if x.UserID == userID && k != keep {
			ids = append(ids, k)
		}
	})
	var wg sync.WaitGroup
	for _, k := range ids {
		if sess, ok := s.sessions.take(k); ok {
			wg.Go(func() { s.endSessionNotify(ctx, sess) })
		}
	}
	wg.Wait()
}

// endUserFlows ends the user's unfinished sign-ins: the browser attempts
// that have proved a factor of the user (Flow.UserID) and the Identity
// Toolkit's sign-ins waiting for a second factor. It runs wherever the
// user's credentials or sessions are taken away (password change,
// revoking all sessions, a second-factor reset, disabling or deleting),
// so a factor proved before that cannot finish a sign-in after it.
func (s *Server) endUserFlows(userID string) {
	var flows, toolkit []string
	s.flows.each(func(k string, f *Flow) {
		if f.UserID == userID {
			flows = append(flows, k)
		}
	})
	s.toolkitMFA.each(func(k string, p *toolkitPending) {
		if p.UserID == userID {
			toolkit = append(toolkit, k)
		}
	})
	for _, k := range flows {
		s.flows.del(k)
	}
	for _, k := range toolkit {
		s.toolkitMFA.del(k)
	}
}
