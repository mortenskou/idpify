package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// Entra ID's refresh tokens: bound to a user and a client but not to one
// API, so a refresh may name any API the client may get and, for a client
// that asks for consent, the user agreed to.

// AADSTS codes of refused refreshes (Entra's error reference).
const (
	aadstsUnsupportedGrant = 70003   // a grant type Entra lacks
	aadstsMalformed        = 9002313 // an unknown refresh token (a malformed or invalid request)
	aadstsInvalidGrant     = 70000   // another client's refresh token, or one this client may not use
	aadstsUserDisabled     = 50057   // the user is disabled
	aadstsUserNotFound     = 50034   // the user no longer exists
	aadstsConsent          = 65001   // the user has not agreed to a scope
	aadstsScope            = 70011   // a scope the API does not expose
	aadstsExpired          = 700082  // the refresh token expired
	aadstsSPAExpired       = 700084  // a single-page app's refresh token passed its fixed lifetime
	aadstsRevoked          = 50173   // the grant was revoked (a password change, the user's sessions revoked)
)

// revokeOnPasswordChange marks the user's refresh tokens of public clients
// revoked under a profile with passwordRevokes, as Entra's revocation table
// has it: for the user's own change (byUser) only those from sign-ins that
// used a password, for an administrator's all of them. Confidential
// clients' refresh tokens stay valid.
func (s *Server) revokeOnPasswordChange(userID string, byUser bool) {
	if !s.prof.passwordRevokes {
		return
	}
	s.issuing.Lock()
	defer s.issuing.Unlock()
	clients := map[string]string{} // refresh token → client
	s.refresh.each(func(k string, g *refreshGrant) {
		if g.UserID == userID && !g.Revoked && (!byUser || slices.Contains(g.AMR, "pwd")) {
			clients[k] = g.ClientID
		}
	})
	for k, id := range clients {
		if c, err := s.store.Client(id); err == nil && c.Public {
			s.refresh.update(k, func(g *refreshGrant) { g.Revoked = true })
		}
	}
}

// entraSPARefresh is the fixed lifetime of a single-page app's refresh
// tokens, from the code's redemption.
const entraSPARefresh = 24 * time.Hour

// entraRefreshScope is the Entra profile's refreshScope: without a scope
// the grant's own; otherwise the request's OIDC scopes, each of which the
// grant must have, the scopes of the first API it names (the others are
// dropped, as Entra returns a token for the first resource only), and
// other scopes only when the grant has them.
func entraRefreshScope(s *Server, c *store.Client, u *store.User, g *refreshGrant, req string) (string, int, *oauthError) {
	if strings.TrimSpace(req) == "" {
		return g.Scope, 0, nil
	}
	granted := strings.Fields(g.Scope)
	first := ""
	var kept, apiScopes []string
	for sc := range strings.FieldsSeq(req) {
		if slices.Contains(oidcScopes, sc) {
			if !slices.Contains(granted, sc) {
				return "", aadstsConsent, &oauthError{400, "invalid_grant", fmt.Sprintf("the user has not consented to %q for this app: it was not in the original grant; sign in again to ask for it", sc)}
			}
			kept = append(kept, sc)
			continue
		}
		id, _, ok := apiScopeParts(sc)
		if ok {
			if api, err := s.store.Client(id); err == nil && len(api.APIScopes) > 0 {
				if first == "" {
					first = id
				}
				if id != first {
					continue
				}
				apiScopes = append(apiScopes, sc)
			}
		} else if !slices.Contains(granted, sc) {
			// Neither an OIDC nor an API scope: only one the grant has.
			return "", aadstsConsent, &oauthError{400, "invalid_grant", fmt.Sprintf("the user has not consented to %q for this app: it was not in the original grant; sign in again to ask for it", sc)}
		}
		kept = append(kept, sc)
	}
	scope := strings.Join(kept, " ")
	if _, oerr := s.resolveScope(scope); oerr != nil {
		return "", aadstsScope, oerr
	}
	if needsConsent(c, u, strings.Join(apiScopes, " "), false) {
		return "", aadstsConsent, &oauthError{400, "invalid_grant", fmt.Sprintf("the user has not consented to %s for this app; sign in again to ask for it", strings.Join(apiScopes, " "))}
	}
	return scope, 0, nil
}

// entraTokenError is the Entra profile's tokenError hook: Entra's error
// body (entraError) on the provider surface, that is at the tenant token
// endpoints; the root /token keeps IdPify's.
func entraTokenError(s *Server, w http.ResponseWriter, r *http.Request, e oauthError, code int) bool {
	if !s.onProviderSurface(r) {
		return false
	}
	entraError(s, w, e, code)
	return true
}

// entraError writes Entra's error body, the one writer for every refusal
// with an AADSTS code (refused refreshes, grants Entra lacks): error, an
// error_description of "AADSTS<code>: " and the text followed by the
// trace, correlation and timestamp lines, error_codes, timestamp in
// Entra's form, and fresh random GUIDs for trace_id and correlation_id.
// Entra's error_uri is left out.
func entraError(s *Server, w http.ResponseWriter, e oauthError, code int) {
	trace, corr := randomUUID(), randomUUID()
	ts := s.now().UTC().Format("2006-01-02 15:04:05Z")
	writeJSON(w, e.status, map[string]any{
		"error": e.code,
		"error_description": fmt.Sprintf("AADSTS%d: %s\r\nTrace ID: %s\r\nCorrelation ID: %s\r\nTimestamp: %s",
			code, e.desc, trace, corr, ts),
		"error_codes":    []int{code},
		"timestamp":      ts,
		"trace_id":       trace,
		"correlation_id": corr,
	})
}
