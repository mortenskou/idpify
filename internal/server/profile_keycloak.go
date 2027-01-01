package server

import (
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// The Keycloak profile: one realm ({issuer}/realms/{realm}) with the
// realm's OpenID Connect paths, its discovery, and the token shapes,
// errors and logout an app built against a Keycloak realm reads. The
// settings come from cfg.KeycloakRealm and cfg.KeycloakClientRoles.
var keycloakProfile = profile{
	name:  config.ProfileKeycloak,
	label: "Keycloak",
	issuer: func(cfg *config.Config) string {
		return cfg.Issuer + "/realms/" + cfg.KeycloakRealm()
	},
	routes: keycloakRoutes,
	// The realm's token path has every grant IdPify has but the
	// on-behalf-of form, which it refuses as an unknown grant type.
	grants: []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, cibaGrantType, tokenExchangeGrantType},
	unsupportedGrant: func(_ *Server, w http.ResponseWriter, _ string) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type", "error_description": "Unsupported grant_type"})
	},
	faults: []option{
		{faultKeycloakNoAudience, "Keycloak: access token without aud"},
		{faultKeycloakMissingRoles, "Keycloak: access token without realm_access and resource_access"},
	},
	claims: keycloakClaims,
	// A loopback redirect URI registered without a port takes any port,
	// localhost included; one registered with a port only that port.
	loopback: loopbackPortless,
	overview: func(s *Server) []option {
		return []option{
			{s.oidcIssuer, "Keycloak realm issuer"},
			{s.oidcIssuer + "/.well-known/openid-configuration", "Keycloak realm discovery"},
			{s.oidcIssuer + "/protocol/saml/descriptor", "Keycloak SAML descriptor"},
		}
	},
	// SAML speaks as the realm: its URL is the entity ID, and assertions
	// carry the realm roles.
	samlIssuer: func(s *Server) string { return s.oidcIssuer },
	samlAttrs: func(s *Server, u *store.User) []saml.Attribute {
		return []saml.Attribute{{Name: "Role", Values: keycloakRealmRoles(s, u)}}
	},
	// Userinfo refusals are in the header alone, with an empty body; every
	// failed token check reads the same.
	userinfoNeedsOpenID: true,
	userinfoError: func(s *Server, w http.ResponseWriter, status int, code, desc string) bool {
		v := fmt.Sprintf(`Bearer realm=%q`, s.cfg.KeycloakRealm())
		switch code {
		case "":
		case "invalid_token":
			v += `, error="invalid_token", error_description="Token verification failed"`
		default:
			v += fmt.Sprintf(`, error=%q, error_description=%q`, code, desc)
		}
		w.Header().Set("WWW-Authenticate", v)
		w.WriteHeader(status)
		return true
	},
	// Introspection names the token's user and client, and its type.
	introspect: func(s *Server, out map[string]any) {
		if u, ok := out["preferred_username"].(string); ok {
			out["username"] = u
		}
		if azp, ok := out["azp"].(string); ok {
			out["client_id"] = azp
		}
		out["token_type"] = "Bearer"
	},
	refusals: map[refusal]oauthError{
		refusalUnknownClient: {401, "invalid_client", "Invalid client or Invalid client credentials"},
		refusalClientSecret:  {401, "unauthorized_client", "Invalid client or Invalid client credentials"},
		refusalCode:          {400, "invalid_grant", "Code not valid"},
		refusalRedirectURI:   {400, "invalid_grant", "Incorrect redirect_uri"},
		refusalPKCE:          {400, "invalid_grant", "PKCE verification failed: Code mismatch"},
		refusalPKCEMissing:   {400, "invalid_grant", "PKCE code verifier not specified"},
		refusalPassword:      {400, "invalid_grant", "Invalid user credentials"},
		refusalRefresh:       {400, "invalid_grant", "Invalid refresh token"},
		refusalCertMissing:   {400, "invalid_request", "Client Certification missing for MTLS HoK Token Binding"},
	},
	// Keycloak's realm offers mutual TLS (its X.509 client authenticator
	// and certificate-bound tokens).
	mtls: true,
	// Keycloak's default client scopes: every request gets profile and
	// email, and its other client scopes may stand next to an API's.
	defaultScopes: []string{"profile", "email"},
	extraScopes:   []string{"address", "phone", "microprofile-jwt", "roles", "web-origins", "acr", "basic"},
	// An access token is for the clients the user has roles of (the
	// requester aside), or for the API a scope names; with neither it has
	// no aud. The ID token is for the client.
	audience: func(s *Server, kind claimKind, c *store.Client, u *store.User, api *apiTarget, def string) (string, bool) {
		if kind != claimsAccessToken || api != nil {
			return def, true
		}
		if c.Fault == faultKeycloakNoAudience {
			return "", false
		}
		if aud := keycloakAudience(s, c, u); len(aud) > 0 {
			return aud[0], true
		}
		return "", false
	},
	// Several such clients make aud an array.
	accessToken: func(s *Server, c *store.Client, u *store.User, api *apiTarget, _ string) (any, bool) {
		if aud := keycloakAudience(s, c, u); api == nil && len(aud) > 1 {
			return aud, false
		}
		return nil, false
	},
	// Every user grant gets a refresh token; a refresh issues a new one and
	// the old one stays usable until it expires (Keycloak's defaults).
	refreshWithoutOffline: true,
	reuseRefresh:          true,
	refreshToken:          keycloakRefreshToken,
	// Ending a session ends its refresh tokens; offline tokens stay.
	sessionEnded: func(s *Server, sess *Session) { s.keycloakEndRefresh(sess.Handle, false) },
	tokenResponse: func(_ *Server, resp map[string]any, sid string, ttl time.Duration) {
		resp["refresh_expires_in"] = 0
		if _, ok := resp["refresh_token"]; ok {
			resp["refresh_expires_in"] = int(ttl.Seconds())
		}
		resp["not-before-policy"] = 0
		if sid != "" {
			resp["session_state"] = sid
		}
	},
	authzParams: func(_ *Server, params map[string]string, sid string) {
		if sid != "" {
			params["session_state"] = sid
		}
	},
	subject: func(s *Server, id string) string { return keycloakSubject(s.oidcIssuer, id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if keycloakSubject(s.oidcIssuer, u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
}

// The Keycloak profile's faults; they have no effect under another profile.
const (
	// faultKeycloakNoAudience leaves aud out of access tokens, as when no
	// audience mapper applies, which resource servers checking aud refuse.
	faultKeycloakNoAudience = "keycloak_no_audience"
	// faultKeycloakMissingRoles leaves realm_access and resource_access
	// out of access tokens, as when the roles scope is removed.
	faultKeycloakMissingRoles = "keycloak_missing_roles"
)

// keycloakSubject is a user's sub in the realm with this issuer: a UUID,
// as Keycloak's user IDs are (the user ID itself when it is one).
func keycloakSubject(issuer, id string) string { return issuerUUID(issuer, id) }

// keycloakPrefix is the realm's OpenID Connect path prefix.
func keycloakPrefix(cfg *config.Config) string {
	return "/realms/" + cfg.KeycloakRealm() + "/protocol/openid-connect/"
}

// keycloakRoutes are the realm's paths, all literal (the realm name has no
// "/", "{" or "}"), so another realm is 404. Each answers CORS as the root
// path it stands for, apart from the authorization and logout endpoints,
// which a browser navigates to, and CIBA, which has no CORS at the root
// either.
func keycloakRoutes(s *Server) []route {
	p := keycloakPrefix(s.cfg)
	rs := []route{
		{"GET /realms/" + s.cfg.KeycloakRealm() + "/.well-known/openid-configuration", s.keycloakDiscovery, "/.well-known/openid-configuration"},
		{p + "auth", s.handleAuthorize, ""},
		{"POST " + p + "token", s.handleToken, "/token"},
		{p + "userinfo", s.handleUserinfo, "/userinfo"},
		{"GET " + p + "certs", s.handleJWKS, "/jwks"},
		{"POST " + p + "token/introspect", s.handleIntrospect, "/introspect"},
		{"POST " + p + "revoke", s.handleRevoke, "/revoke"},
		{"POST " + p + "ext/par/request", s.handlePAR, "/par"},
		{p + "logout", s.keycloakLogout, ""},
		{"/realms/" + s.cfg.KeycloakRealm() + "/protocol/saml", s.samlByMessage, ""},
		{"GET /realms/" + s.cfg.KeycloakRealm() + "/protocol/saml/descriptor", s.outageWrap("saml_metadata", s.keycloakDescriptor), ""},
	}
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST " + p + "auth/device", s.handleDeviceAuthorization, "/device_authorization"})
	}
	if s.cfg.CIBA.Enabled {
		rs = append(rs, route{"POST " + p + "ext/ciba/auth", s.handleBCAuthorize, ""})
	}
	return rs
}

// keycloakDiscovery serves the realm's discovery document: the root
// document with the realm's endpoints, less what the realm lacks.
// Registration stays at the root, which serves it for every issuer.
func (s *Server) keycloakDiscovery(w http.ResponseWriter, r *http.Request) {
	p := s.cfg.Issuer + keycloakPrefix(s.cfg)
	doc := s.discoveryDoc(s.oidcIssuer, p+"auth", p+"token", p+"logout", p+"certs", p+"auth/device")
	doc["userinfo_endpoint"], doc["introspection_endpoint"], doc["revocation_endpoint"] = p+"userinfo", p+"token/introspect", p+"revoke"
	doc["pushed_authorization_request_endpoint"] = p + "ext/par/request"
	if _, ok := doc["backchannel_authentication_endpoint"]; ok {
		doc["backchannel_authentication_endpoint"] = p + "ext/ciba/auth"
	}
	s.providerDiscovery(doc)
	writeJSON(w, http.StatusOK, doc)
}

// keycloakAccountRoles are the account client's roles every user of a
// realm has by default.
var keycloakAccountRoles = []string{"manage-account", "manage-account-links", "view-profile"}

// keycloakRealmRoles are a user's realm roles: the realm's default roles
// and the user's IdPify groups.
func keycloakRealmRoles(s *Server, u *store.User) []string {
	roles := []string{"default-roles-" + s.cfg.KeycloakRealm(), "offline_access", "uma_authorization"}
	for _, g := range u.Groups {
		if !slices.Contains(roles, g) {
			roles = append(roles, g)
		}
	}
	return roles
}

// keycloakResourceRoles are a user's client roles by client ID: the
// account client's, and those client_roles gives the user's groups, each
// list in the configured order without repeats.
func keycloakResourceRoles(s *Server, u *store.User) map[string][]string {
	out := map[string][]string{"account": keycloakAccountRoles}
	for client, groups := range s.cfg.KeycloakClientRoles() {
		var roles []string
		for _, g := range u.Groups {
			for _, r := range groups[g] {
				if !slices.Contains(roles, r) {
					roles = append(roles, r)
				}
			}
		}
		if len(roles) > 0 {
			out[client] = roles
		}
	}
	return out
}

// keycloakAudience is an access token's aud without an API: the clients
// the user has roles of other than the requester, sorted, then account.
// App-only tokens have none.
func keycloakAudience(s *Server, c *store.Client, u *store.User) []string {
	if u == nil {
		return nil
	}
	var aud []string
	for client := range keycloakResourceRoles(s, u) {
		if client != "account" && client != c.ID {
			aud = append(aud, client)
		}
	}
	slices.Sort(aud)
	if c.ID != "account" {
		aud = append(aud, "account")
	}
	return aud
}

// keycloakOrigins are a client's web origins as allowed-origins shows
// them: its redirect URIs' origins and its allowed origins, or "*".
func keycloakOrigins(c *store.Client) []string {
	if c.AllowAnyOrigin {
		return []string{"*"}
	}
	out := []string{}
	for _, u := range c.RedirectURIs {
		if o, ok := config.RedirectOrigin(u); ok && !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	for _, o := range c.AllowedOrigins {
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// keycloakClaims adds Keycloak's claims. Every token: typ, azp and
// preferred_username. Access tokens: the profile and email claims of the
// scope, allowed-origins, and the roles (realm_access, resource_access).
// ID tokens: acr as Keycloak's level (1, or 2 after two factors). groups
// only with microprofile-jwt, as the realm roles, with upn. It runs after
// the custom claims, so none of them can be overridden.
func keycloakClaims(s *Server, c claimCtx, m map[string]any) {
	delete(m, "groups")
	switch c.kind {
	case claimsAccessToken:
		m["typ"], m["azp"] = "Bearer", c.client.ID
		m["allowed-origins"] = keycloakOrigins(c.client)
		if c.user == nil {
			m["preferred_username"] = "service-account-" + c.client.ID
			if c.client.Fault != faultKeycloakMissingRoles {
				m["realm_access"] = map[string]any{"roles": []string{"default-roles-" + s.cfg.KeycloakRealm(), "offline_access", "uma_authorization"}}
			}
			return
		}
		maps.Copy(m, standardClaims(c.user, c.scope))
		delete(m, "groups")
		if c.client.Fault != faultKeycloakMissingRoles {
			m["realm_access"] = map[string]any{"roles": keycloakRealmRoles(s, c.user)}
			ra := map[string]any{}
			for client, roles := range keycloakResourceRoles(s, c.user) {
				ra[client] = map[string]any{"roles": roles}
			}
			m["resource_access"] = ra
		}
	case claimsIDToken:
		m["typ"], m["azp"] = "ID", c.client.ID
		// IdPify's mfa is level 2, as in a realm whose step-up flow
		// asks for a second factor at level 2; anything else is 1.
		if m["acr"] == "mfa" {
			m["acr"] = "2"
		} else {
			m["acr"] = "1"
		}
	}
	if c.user == nil {
		return
	}
	m["preferred_username"] = c.user.Username
	if c.kind != claimsUserinfo && slices.Contains(strings.Fields(c.scope), "microprofile-jwt") {
		m["upn"], m["groups"] = c.user.Username, keycloakRealmRoles(s, c.user)
	}
}

// keycloakRefreshToken is a refresh token as Keycloak hands it out: a JWT
// signed HS512 that apps such as keycloak-js decode for its expiry, typ
// Refresh, or Offline with offline_access. Its jti is the random value
// IdPify would hand out; the signature is never checked (the grant is
// found by the whole string).
func keycloakRefreshToken(s *Server, g *refreshGrant, u *store.User, random string, ttl time.Duration) string {
	typ := "Refresh"
	if slices.Contains(strings.Fields(g.Scope), "offline_access") {
		typ = "Offline"
	}
	claims := map[string]any{
		"iss": s.oidcIssuer, "aud": s.oidcIssuer, "sub": s.subjectOf(u.ID), "azp": g.ClientID, "typ": typ,
		"scope": g.Scope, "jti": random, "iat": g.Issued.Unix(), "exp": g.Issued.Add(ttl).Unix(),
	}
	if g.SID != "" {
		claims["sid"] = g.SID
	}
	tok, err := jose.SignHS512(claims, "JWT", s.refreshKey)
	if err != nil {
		return random // the key is made at start, so this does not happen
	}
	return tok
}
