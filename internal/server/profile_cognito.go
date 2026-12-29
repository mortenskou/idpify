package server

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The Amazon Cognito user pool profile: the pool issuer, the pool's
// discovery and key paths, the managed-login (hosted UI) endpoints at the
// root of the host, and Cognito's token shapes. The pool ID comes from
// cfg.CognitoPoolID.
var cognitoProfile = profile{
	name:  config.ProfileCognito,
	label: "Amazon Cognito",
	// Cognito wants the registered port of a loopback redirect URI.
	loopback: loopbackExact,
	issuer: func(cfg *config.Config) string {
		return cfg.Issuer + "/" + cfg.CognitoPoolID()
	},
	routes: cognitoRoutes,
	overview: func(s *Server) []option {
		return []option{
			{s.oidcIssuer, "Cognito issuer"},
			{s.oidcIssuer + "/.well-known/openid-configuration", "Cognito discovery"},
		}
	},
	claims: cognitoClaims,
	// Cognito's reserved scope and its phone scope may stand next to a
	// resource server's scopes, and access tokens keep every scope asked
	// for ({resourceServerIdentifier}/{scope}, as in a pool).
	extraScopes:   []string{"phone", "aws.cognito.signin.user.admin"},
	fullAPIScopes: true,
	// Refresh tokens do not rotate (Cognito's default), and only they can
	// be revoked at the managed-login revocation endpoint.
	keepRefresh: true,
	// Cognito has no offline_access: every code-grant sign-in gets a
	// refresh token.
	refreshWithoutOffline: true,
	revokeRefreshOnly:     "/oauth2/revoke",
	logoutParams:          cognitoLogout,
	faults:                []option{{faultCognitoWrongTokenUse, "Cognito: swapped token_use (ID token says access)"}},
	// The ID token is addressed to the client; access tokens have no aud
	// and name the client in client_id, which Cognito verifiers check.
	audience: func(_ *Server, kind claimKind, c *store.Client, _ *store.User, api *apiTarget, def string) (string, bool) {
		return def, kind == claimsIDToken
	},
	// /oauth2/token has only these grants, and refuses others with a bare
	// error; Cognito has no DPoP, introspection, registration or PAR.
	grants: []string{"authorization_code", "refresh_token", "client_credentials"},
	unsupportedGrant: func(_ *Server, w http.ResponseWriter, _ string) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	},
	noDiscovery: []string{"introspection_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint",
		"require_pushed_authorization_requests"},
	noDPoP:  true,
	subject: func(s *Server, id string) string { return cognitoSubject(s.oidcIssuer, id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if cognitoSubject(s.oidcIssuer, u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
}

// cognitoRoutes are the pool paths and the managed-login endpoints, all
// literal, so any other pool ID is 404. Each answers CORS as the root path
// it stands for, apart from the authorization endpoint, which a browser
// navigates to.
func cognitoRoutes(s *Server) []route {
	p := "/" + s.cfg.CognitoPoolID()
	return []route{
		{"GET " + p + "/.well-known/openid-configuration", s.cognitoDiscovery, "/.well-known/openid-configuration"},
		{"GET " + p + "/.well-known/jwks.json", s.handleJWKS, "/jwks"},
		{"GET /oauth2/authorize", s.handleAuthorize, ""},
		{"POST /oauth2/token", s.handleToken, "/token"},
		{"/oauth2/userInfo", s.handleUserinfo, "/userinfo"},
		{"POST /oauth2/revoke", s.handleRevoke, "/revoke"},
	}
}

// cognitoDiscovery serves the pool's discovery document: the pool issuer,
// the managed-login endpoints and the pool key set. It lists no
// end_session_endpoint (design.md, Open questions), so an app that signs
// out here uses Cognito's /logout parameters, as it must against a pool.
func (s *Server) cognitoDiscovery(w http.ResponseWriter, r *http.Request) {
	iss := s.cfg.Issuer
	doc := s.discoveryDoc(s.oidcIssuer, iss+"/oauth2/authorize", iss+"/oauth2/token", "",
		s.oidcIssuer+"/.well-known/jwks.json", iss+"/device_authorization")
	doc["userinfo_endpoint"], doc["revocation_endpoint"] = iss+"/oauth2/userInfo", iss+"/oauth2/revoke"
	delete(doc, "end_session_endpoint")
	s.providerDiscovery(doc)
	writeJSON(w, http.StatusOK, doc)
}

// urlNamespace is RFC 9562's namespace for URLs.
const urlNamespace = "6ba7b811-9dad-11d1-80b4-00c04fd430c8"

// cognitoSubject is a user's sub in the pool with this issuer.
func cognitoSubject(issuer, id string) string { return issuerUUID(issuer, id) }

// issuerUUID is a user's UUID under an issuer: the user ID in lower case
// when it is a UUID, otherwise a name-based UUID of the ID in the issuer's
// own namespace, so it is stable whenever the ID is and differs from
// issuer to issuer.
func issuerUUID(issuer, id string) string {
	if isGUID(id) {
		return strings.ToLower(id)
	}
	return nameUUID(nameUUID(urlNamespace, issuer), id)
}

// faultCognitoWrongTokenUse swaps token_use: the ID token says access and
// the access token says id. It has no effect under another profile.
const faultCognitoWrongTokenUse = "cognito_wrong_token_use"

// cognitoClaims adds Cognito's claims for each kind of token: token_use,
// the username, the groups, the sign-in's lineage and the access token
// version, and turns custom: attributes into strings, as Cognito writes
// them. It runs after the custom claims, so none of them can be overridden.
func cognitoClaims(s *Server, c claimCtx, m map[string]any) {
	for k, v := range m {
		if strings.HasPrefix(k, "custom:") {
			if _, ok := v.(string); !ok {
				m[k] = fmt.Sprint(v)
			}
		}
	}
	if c.kind != claimsAccessToken && openidAlone(c.scope) {
		// openid alone gives every attribute, as profile and email would.
		maps.Copy(m, standardClaims(c.user, "profile email"))
	}
	switch c.kind {
	case claimsUserinfo:
		m["username"] = c.user.Username
		if v, ok := m["email_verified"].(bool); ok {
			m["email_verified"] = fmt.Sprint(v)
		}
		return
	case claimsIDToken:
		m["token_use"], m["cognito:username"] = "id", c.user.Username
		if c.client.Fault == faultCognitoWrongTokenUse {
			m["token_use"] = "access"
		}
	case claimsAccessToken:
		m["token_use"], m["version"] = "access", 2
		if c.user != nil {
			m["username"] = c.user.Username
		}
		switch c.client.Fault {
		case faultCognitoWrongTokenUse:
			m["token_use"] = "id"
		case faultWrongAudience:
			// Cognito verifiers check client_id where others check aud.
			m["client_id"] = "urn:idpify:wrong-audience"
		}
	}
	m["jti"] = randomUUID()
	if c.user == nil {
		return // an app-only token
	}
	m["origin_jti"], m["event_id"] = c.lineage.OriginJTI, c.lineage.EventID
	delete(m, "cognito:groups")
	if len(c.user.Groups) > 0 {
		m["cognito:groups"] = slices.Clone(c.user.Groups)
	}
}

// openidAlone reports whether scope asks for openid and none of the scopes
// that narrow Cognito's attributes (profile, email, phone).
func openidAlone(scope string) bool {
	f := strings.Fields(scope)
	return slices.Contains(f, "openid") && !slices.ContainsFunc(f, func(sc string) bool {
		return sc == "profile" || sc == "email" || sc == "phone"
	})
}

// cognitoLogout reads Cognito's /logout parameters. With logout_uri, which
// must be one of the client's post-logout redirect URIs exactly, the
// logout ends there, unchanged (Cognito ignores the other parameters).
// Without it, redirect_uri and response_type start a new sign-in at the
// managed-login authorization endpoint, which checks them as any request.
func cognitoLogout(s *Server, form url.Values) (string, bool, string) {
	if form.Has("logout_uri") {
		c, err := s.store.Client(form.Get("client_id"))
		switch {
		case err != nil:
			return "", true, "You were signed out, but logout_uri needs the client_id of a registered app, so you were not sent back."
		case !slices.Contains(c.PostLogoutRedirectURIs, form.Get("logout_uri")):
			return "", true, "You were signed out, but logout_uri is not a sign-out URL registered for this app, so you were not sent back. Add it to the app's post-logout redirect URIs."
		}
		return form.Get("logout_uri"), true, ""
	}
	if form.Get("redirect_uri") == "" || form.Get("response_type") == "" {
		return "", false, ""
	}
	q := url.Values{}
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method"} {
		if form.Has(k) {
			q.Set(k, form.Get(k))
		}
	}
	return "/oauth2/authorize?" + q.Encode(), true, ""
}
