package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// APIs and token exchange. An API is a client with API scopes. A scope
// api://<id>/<name> or <id>/<name>, where <id> is such a client and <name>
// one of its scopes or .default, makes the access token's audience that
// client (resolveScope, used by issueTokens for every grant).

// oidcScopes are the scopes that may stand next to an API's scopes.
var oidcScopes = []string{"openid", "profile", "email", "groups", "offline_access"}

// apiTarget is the API a scope names, and the API's scope names it asks
// for, in the API's configured order.
type apiTarget struct {
	Client *store.Client
	Names  []string
	// ByAudience says the API was named by an audience parameter (or a
	// profile's default audience), not by a scope; it is then carried on
	// the code and refresh token (apiRequest).
	ByAudience bool
}

// apiRequest is what decides a token's API: the request's audience
// parameter (or the one carried on its code or refresh token), its scope,
// the grant, the client and the user (nil for an app-only token and when
// an authorization request is checked before sign-in).
type apiRequest struct {
	audience, scope, grant string
	client                 *store.Client
	user                   *store.User
}

// apiFor finds the API a token is for and the scope the tokens carry: the
// profile's apiScope hook, or resolveScope with the scope unchanged (the
// audience is then not read).
func (s *Server) apiFor(r apiRequest) (*apiTarget, string, *oauthError) {
	if f := s.prof.apiScope; f != nil {
		return f(s, r)
	}
	t, oerr := s.resolveScope(r.scope)
	return t, r.scope, oerr
}

// apiScopeParts splits a scope that has the shape of an API scope into the
// client ID and the scope name.
func apiScopeParts(sc string) (id, name string, ok bool) {
	sc = strings.TrimPrefix(sc, "api://")
	i := strings.LastIndexByte(sc, '/')
	if i <= 0 || i == len(sc)-1 {
		return "", "", false
	}
	return sc[:i], sc[i+1:], true
}

// resolveScope finds the API that a scope names. It returns nil when no
// scope names an API client, and invalid_scope for a name the API does not
// expose, scopes of two APIs, or an API scope next to a scope that is
// neither an OIDC scope nor another scope of the same API.
func (s *Server) resolveScope(scope string) (*apiTarget, *oauthError) {
	var api *store.Client
	asked := map[string]bool{}
	var others []string
	for sc := range strings.FieldsSeq(scope) {
		if slices.Contains(oidcScopes, sc) || slices.Contains(s.prof.extraScopes, sc) {
			continue
		}
		id, name, ok := apiScopeParts(s.unprefixScope(sc))
		var c *store.Client
		if ok {
			if found, err := s.store.Client(id); err == nil && len(found.APIScopes) > 0 {
				c = found
			}
		}
		if c == nil {
			others = append(others, sc)
			continue
		}
		if name != ".default" && !slices.Contains(c.APIScopes, name) {
			return nil, &oauthError{400, "invalid_scope", fmt.Sprintf("API %q does not expose the scope %q; it exposes: %s", c.ID, name, strings.Join(c.APIScopes, ", "))}
		}
		if api != nil && api.ID != c.ID {
			return nil, &oauthError{400, "invalid_scope", fmt.Sprintf("a request may name scopes of one API only, not of both %q and %q", api.ID, c.ID)}
		}
		api = c
		asked[name] = true
	}
	if api == nil {
		return nil, nil
	}
	if len(others) > 0 {
		return nil, &oauthError{400, "invalid_scope", fmt.Sprintf("scope %q cannot be combined with the API scopes of %q; only %s may be", others[0], api.ID, strings.Join(append(slices.Clone(oidcScopes), s.prof.extraScopes...), ", "))}
	}
	t := &apiTarget{Client: api}
	for _, n := range api.APIScopes {
		if asked[n] || asked[".default"] {
			t.Names = append(t.Names, n)
		}
	}
	return t, nil
}

// The two exchange grants: RFC 8693 token exchange and Entra's
// on-behalf-of (RFC 7523's jwt-bearer grant with requested_token_use).
const (
	tokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	jwtBearerGrantType     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	accessTokenTypeURN     = "urn:ietf:params:oauth:token-type:access_token"
)

// exchangeGrant swaps a user's access token for the requesting client for
// one addressed to an API: RFC 8693 (with issued_token_type in the answer)
// or on-behalf-of. Neither gives an ID token; on-behalf-of gives a refresh
// token with offline_access, as Entra does, RFC 8693 none.
//
// An RFC 8693 actor token (an access token addressed to the requester)
// makes the new token's act claim, nesting the subject token's; without
// one the subject token's act is kept. At the provider surface (prov)
// actor tokens and resource stay refused.
func (s *Server) exchangeGrant(ctx context.Context, w http.ResponseWriter, client *store.Client, f url.Values, jkt, x5t string, prov bool) {
	if !client.TokenExchange || client.Public {
		tokenError(w, oauthError{400, "unauthorized_client", "this client may not exchange tokens; an administrator can allow it (token_exchange) for a confidential client"})
		return
	}
	rfc8693 := f.Get("grant_type") == tokenExchangeGrantType
	subject, scope, audience := f.Get("assertion"), f.Get("scope"), ""
	actorTok, actorType := f.Get("actor_token"), f.Get("actor_token_type")
	if !rfc8693 {
		switch {
		case f.Get("requested_token_use") != "on_behalf_of":
			tokenError(w, oauthError{400, "invalid_request", "requested_token_use must be on_behalf_of; the plain jwt-bearer grant is not supported"})
			return
		case subject == "":
			tokenError(w, oauthError{400, "invalid_request", "assertion (the user's access token) is required"})
			return
		}
	} else {
		switch {
		case prov && (actorTok != "" || actorType != ""):
			tokenError(w, oauthError{400, "invalid_request", "actor tokens (delegation) are not supported"})
			return
		case actorTok != "" && actorType == "":
			tokenError(w, oauthError{400, "invalid_request", "actor_token_type is required with actor_token"})
			return
		case actorType != "" && actorTok == "":
			tokenError(w, oauthError{400, "invalid_request", "actor_token_type is given without an actor_token"})
			return
		case actorType != "" && actorType != accessTokenTypeURN:
			tokenError(w, oauthError{400, "invalid_request", "actor_token_type must be " + accessTokenTypeURN})
			return
		case f.Get("subject_token") == "":
			tokenError(w, oauthError{400, "invalid_request", "subject_token is required"})
			return
		case f.Get("subject_token_type") != accessTokenTypeURN:
			tokenError(w, oauthError{400, "invalid_request", "subject_token_type must be " + accessTokenTypeURN})
			return
		case f.Has("requested_token_type") && f.Get("requested_token_type") != accessTokenTypeURN:
			tokenError(w, oauthError{400, "invalid_request", "requested_token_type must be " + accessTokenTypeURN + " or left out"})
			return
		case prov && f.Has("resource"):
			tokenError(w, oauthError{400, "invalid_target", "resource is not supported; name the API with scope or audience"})
			return
		}
		subject, audience = f.Get("subject_token"), f.Get("audience")
		if audience != "" {
			if c, err := s.store.Client(audience); err != nil || len(c.APIScopes) == 0 {
				tokenError(w, oauthError{400, "invalid_target", fmt.Sprintf("audience %q is not a client that exposes API scopes", audience)})
				return
			}
			if scope == "" {
				scope = audience + "/.default"
			}
		}
	}
	claims, err := s.verifyAccessToken(subject)
	if err != nil {
		tokenError(w, oauthError{400, "invalid_grant", "the subject token is not a valid access token of this identity provider: " + err.Error()})
		return
	}
	authTimeUnix, isUser := jose.NumericClaim(claims, "auth_time")
	switch {
	case !s.addressedTo(claims, client.ID):
		tokenError(w, oauthError{400, "invalid_grant", fmt.Sprintf("the subject token is addressed to %v, not to the requesting client %q", s.addressee(claims), client.ID)})
		return
	case !isUser:
		tokenError(w, oauthError{400, "invalid_grant", "the subject token was issued to an app, not for a user; only user tokens can be exchanged"})
		return
	}
	u, err := s.tokenUser(claims)
	if err != nil || u.Disabled {
		tokenError(w, oauthError{400, "invalid_grant", "the subject token's user no longer exists or is disabled"})
		return
	}
	if issuedBeforeRevocation(u, claims) {
		tokenError(w, oauthError{400, "invalid_grant", "the subject token was issued before all of the user's sessions were revoked"})
		return
	}
	target, oerr := s.resolveScope(scope)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	if target == nil {
		tokenError(w, oauthError{400, "invalid_scope", "scope must name an API's scopes, as api://<client_id>/<name> or api://<client_id>/.default"})
		return
	}
	if audience != "" && audience != target.Client.ID {
		tokenError(w, oauthError{400, "invalid_target", fmt.Sprintf("audience %q does not match the API %q that scope names", audience, target.Client.ID)})
		return
	}
	if needsConsent(client, u, scope, false) {
		writeJSON(w, 400, map[string]string{"error": "invalid_grant", "suberror": "consent_required",
			"error_description": fmt.Sprintf("the user has not agreed to these scopes for %q; they agree by signing in to it once with these scopes", client.ID)})
		return
	}
	act, _ := claims["act"].(map[string]any)
	if actorTok != "" {
		ac, err := s.verifyAccessToken(actorTok)
		if err != nil {
			tokenError(w, oauthError{400, "invalid_grant", "the actor token is not a valid access token of this identity provider: " + err.Error()})
			return
		}
		if !s.addressedTo(ac, client.ID) {
			tokenError(w, oauthError{400, "invalid_grant", fmt.Sprintf("the actor token is addressed to %v, not to the requesting client %q", s.addressee(ac), client.ID)})
			return
		}
		if _, ofUser := jose.NumericClaim(ac, "auth_time"); ofUser {
			au, err := s.tokenUser(ac)
			if err != nil || au.Disabled {
				tokenError(w, oauthError{400, "invalid_grant", "the actor token's user no longer exists or is disabled"})
				return
			}
			if issuedBeforeRevocation(au, ac) {
				tokenError(w, oauthError{400, "invalid_grant", "the actor token was issued before all of its user's sessions were revoked"})
				return
			}
		}
		na := map[string]any{"sub": ac["sub"]}
		if act != nil {
			na["act"] = act
		}
		act = na
	}
	sid, _ := claims["sid"].(string)
	authTime := time.Unix(authTimeUnix, 0)
	var amr []string
	if list, ok := claims["amr"].([]any); ok {
		for _, m := range list {
			if v, ok := m.(string); ok {
				amr = append(amr, v)
			}
		}
	}
	resp, oerr := s.buildTokens(ctx, client, u, scope, "", sid, authTime, amr, tokenOpts{jkt: jkt, x5t: x5t, refresh: !rfc8693, exchange: !rfc8693, act: act})
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	delete(resp, "id_token") // also when openid is asked for, as MSAL does
	if rfc8693 {
		resp["issued_token_type"] = accessTokenTypeURN
	}
	writeJSON(w, 200, resp)
}

// addressee is whom an access token is for: its aud, or, under a profile
// whose access tokens have none, the API that its scope names (nil when
// it names none).
func (s *Server) addressee(claims map[string]any) any {
	if aud, ok := claims["aud"]; ok || s.prof.audience == nil {
		return aud
	}
	scope, _ := claims["scope"].(string)
	if t, oerr := s.resolveScope(scope); oerr == nil && t != nil {
		return t.Client.ID
	}
	return nil
}

// addressedTo says whether an access token is addressed to the client: its
// addressee, or one of the values of an aud array.
func (s *Server) addressedTo(claims map[string]any, id string) bool {
	switch a := s.addressee(claims).(type) {
	case string:
		return a == id
	case []any:
		return slices.Contains(a, any(id))
	}
	return false
}

// unprefixScope removes the profile's API scope prefix from sc, if any.
func (s *Server) unprefixScope(sc string) string {
	if f := s.prof.apiScopePrefix; f != nil {
		return strings.TrimPrefix(sc, f(s))
	}
	return sc
}

// issuedBeforeRevocation reports whether an access token of u was issued
// at or before the last time all of u's sessions were revoked. iat has
// whole seconds, so a token of the revocation's own second counts as
// before it: a token issued just after is refused for that second rather
// than one issued just before let through. A token without iat is an
// opaque one, and the revocation removed every opaque token it found.
func issuedBeforeRevocation(u *store.User, claims map[string]any) bool {
	if u.SessionsRevokedAt.IsZero() {
		return false
	}
	iat, ok := jose.NumericClaim(claims, "iat")
	return ok && iat <= u.SessionsRevokedAt.Unix()
}
