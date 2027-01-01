package server

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The Auth0 profile: the tenant issuer with Auth0's trailing slash, Auth0's
// endpoint paths next to IdPify's, the audience parameter that picks the
// API, opaque access tokens without one, provider-prefixed subjects,
// Auth0's claims, role-based permissions, organizations and Auth0's two
// logout endpoints. The settings come from cfg.Auth0().
var auth0Profile = profile{
	name:  config.ProfileAuth0,
	label: "Auth0",
	// Auth0 wants the registered port, at its /authorize.
	loopback:            loopbackExact,
	loopbackAtAuthorize: true,
	// Auth0's rate limit headers; its 429 body for the Authentication API
	// is not documented, so IdPify's is sent.
	rateLimitHeaders: "x-ratelimit-",
	// Brute-force protection's answers.
	lockedPage:  auth0Blocked,
	lockedGrant: auth0LockedGrant,
	// Auth0: blocking ends the session but not refresh tokens, which an
	// administrator revokes separately.
	reenableKeepsRefresh: true,
	// Auth0 SDKs build https://{domain}/ and compare it exactly.
	issuer:    func(cfg *config.Config) string { return cfg.Issuer + "/" },
	routes:    auth0Routes,
	device:    auth0Device,
	discovery: auth0Discovery,
	overview: func(s *Server) []option {
		a := s.cfg.Auth0()
		aud := a.DefaultAudience
		if aud == "" {
			aud = "None"
		}
		u, _ := url.Parse(s.cfg.Issuer)
		return []option{
			{u.Host, "Auth0 domain"},
			{s.oidcIssuer, "Auth0 issuer"},
			{s.cfg.Issuer + "/.well-known/openid-configuration", "Auth0 discovery"},
			{aud, "Default audience"},
			{strconv.Itoa(len(a.Organizations)), "Organizations"},
			{sessionCookieNote(s), "Session cookie"},
		}
	},
	// A user's sub is {provider}|{user id}, as Auth0's user IDs are.
	subject: func(s *Server, id string) string { return s.cfg.Auth0().Provider + "|" + id },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		id, ok := strings.CutPrefix(sub, s.cfg.Auth0().Provider+"|")
		if !ok {
			return nil, store.ErrNotFound
		}
		return s.store.User(id)
	},
	claims: auth0Claims,
	organization: func(s *Server, v string) (string, string) {
		a := s.cfg.Auth0()
		if o := a.Org(v); o != nil {
			return o.ID, ""
		}
		if o := a.OrgByName(v); o != nil && a.OrganizationNames {
			return o.ID, ""
		}
		if a.OrgByName(v) != nil {
			return "", fmt.Sprintf("the organization parameter %q is an organization name, which is accepted only with emulate.auth0.organization_names; send its ID", v)
		}
		return "", fmt.Sprintf("the organization parameter %q names no configured organization (emulate.auth0.organizations); send an organization ID such as org_…", v)
	},
	orgMember: func(s *Server, id string, u *store.User) bool {
		o := s.cfg.Auth0().Org(id)
		return o != nil && slices.Contains(o.Members, u.Username)
	},
	apiScope:    auth0APIScope,
	accessToken: auth0AccessToken,
	accessTokenTyp: func(s *Server, api *apiTarget) string {
		if api != nil && s.cfg.Auth0().RFC9068(api.Client.ID) {
			return "at+jwt"
		}
		return "JWT"
	},
	// Userinfo takes an access token only when it was issued for it.
	userinfoAudience: func(s *Server, aud any) error {
		if !audienceHas(aud, []string{s.oidcIssuer + "userinfo"}) {
			return fmt.Errorf("this access token is not for userinfo: its aud lacks %suserinfo; ask for the openid scope", s.oidcIssuer)
		}
		return nil
	},
	// Auth0 SDKs (auth0-python, auth0.js) post JSON to these.
	jsonPaths: []string{"/oauth/token", "/oauth/revoke", "/oauth/device/code"},
	// auth0-spa-js's silent authentication and loginWithPopup.
	responseModes: []string{webMessage},
	// Auth0's session cookie is SameSite=None and Secure.
	crossSiteSession: true,
	// Auth0 has no on-behalf-of grant, and its token exchange (Custom
	// Token Exchange) reserves urn:ietf subject token types; root
	// discovery is Auth0's, and Auth0 has no introspection endpoint (its
	// registration path is not served).
	grantCheck:   auth0GrantCheck,
	hiddenGrants: []string{tokenExchangeGrantType, jwtBearerGrantType},
	noDiscovery:  []string{"introspection_endpoint", "registration_endpoint"},
	providerRoot: func(*Server) []string { return []string{discoveryPath, oauthMetadataPath} },
	faults: []option{
		{faultAuth0MissingAudience, "Auth0: access token for userinfo only (no API audience)"},
		{faultAuth0MissingPermission, "Auth0: API scopes and permissions left out"},
		{faultAuth0WrongOrg, "Auth0: another organization's org_id and org_name"},
	},
}

// The Auth0 profile's faults; they have no effect under another profile.
const (
	// faultAuth0MissingAudience makes the access token a JWT addressed to
	// {issuer}userinfo only, as when an app forgets the audience.
	faultAuth0MissingAudience = "auth0_missing_audience"
	// faultAuth0MissingPermission leaves the API scopes out of scope and
	// makes permissions empty.
	faultAuth0MissingPermission = "auth0_missing_permission"
	// faultAuth0WrongOrg puts another organization in org_id and org_name.
	faultAuth0WrongOrg = "auth0_wrong_org"
)

// auth0GrantCheck refuses at Auth0's paths IdPify's exchange grants:
// on-behalf-of, which Auth0 does not have, and RFC 8693 with a urn:ietf
// subject token type, which Auth0 reserves. The descriptions are IdPify's.
func auth0GrantCheck(_ *Server, f url.Values) *oauthError {
	switch g := f.Get("grant_type"); {
	case g == jwtBearerGrantType && f.Get("requested_token_use") != "":
		return &oauthError{400, "invalid_request", "Auth0 has no on-behalf-of grant (requested_token_use)"}
	case g == tokenExchangeGrantType && strings.HasPrefix(f.Get("subject_token_type"), "urn:ietf:"):
		return &oauthError{400, "invalid_request", "subject_token_type " + f.Get("subject_token_type") + " is reserved: Auth0's token exchange takes only a tenant's own token types"}
	}
	return nil
}

// auth0Routes are Auth0's paths that IdPify does not already serve, all
// literal. /authorize, /userinfo and discovery are IdPify's root paths.
// Each endpoint a browser app calls answers CORS as the root path it
// stands for; the logout endpoints, which a browser navigates to, answer
// none.
func auth0Routes(s *Server) []route {
	rs := []route{
		{"POST /oauth/token", s.handleToken, "/token"},
		{"POST /oauth/revoke", s.handleRevoke, "/revoke"},
		{"POST /oauth/par", s.handlePAR, "/par"},
		{"GET /.well-known/jwks.json", s.handleJWKS, "/jwks"},
		{"/v2/logout", s.auth0Logout, ""},
		{"/oidc/logout", s.auth0OIDCLogout, ""},
	}
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST /oauth/device/code", s.handleDeviceAuthorization, "/device_authorization"})
	}
	return rs
}

// auth0Discovery lists Auth0's paths in the root discovery document.
func auth0Discovery(s *Server, doc map[string]any) {
	iss := s.cfg.Issuer
	doc["token_endpoint"] = iss + "/oauth/token"
	doc["jwks_uri"] = iss + "/.well-known/jwks.json"
	doc["revocation_endpoint"] = iss + "/oauth/revoke"
	doc["end_session_endpoint"] = iss + "/oidc/logout"
	doc["pushed_authorization_request_endpoint"] = iss + "/oauth/par"
	if _, ok := doc["device_authorization_endpoint"]; ok {
		doc["device_authorization_endpoint"] = iss + "/oauth/device/code"
	}
}

// auth0Restricted are the claim names Auth0 does not let custom claims
// use, among those IdPify could otherwise send from a user's claims: a
// custom claim so named is dropped, as Auth0 drops it without failing
// (https://auth0.com/docs/secure/tokens/json-web-tokens/create-custom-claims,
// "Restricted claims"). The registered JWT and OIDC claims are protected
// by the claim order already, and azp, client_id and cnf are always
// IdPify's own, set after the custom claims.
var auth0Restricted = []string{"roles", "permissions", "groups", "org_id", "org_name", "gty",
	"act", "may_act", "authorization_details", "entitlements", "object_id"}

// auth0Claims adds Auth0's claims. It runs after the custom claims, so
// none of them can be overridden. Restricted names are dropped first; then
// access tokens get azp, gty and, for an app, sub {client_id}@clients; user
// tokens and userinfo get nickname and updated_at with the profile scope,
// the groups under groups_claim, permissions (access tokens, with
// role-based access control) and the organization (tokens).
func auth0Claims(s *Server, c claimCtx, m map[string]any) {
	for _, k := range auth0Restricted {
		delete(m, k)
	}
	a := s.cfg.Auth0()
	if c.kind != claimsAccessToken {
		// Auth0 restricts jti, and an ID token without one is what tells
		// it from an access token of typ JWT (accessTokenTyp).
		delete(m, "jti")
	}
	if c.kind == claimsAccessToken && (c.api == nil || !a.RFC9068(c.api.Client.ID)) {
		m["azp"] = c.client.ID
		if g := auth0GrantTypes[c.grant]; g != "" {
			m["gty"] = g
		}
	}
	if c.kind == claimsAccessToken {
		if c.user == nil {
			m["sub"] = c.client.ID + "@clients" // an app-only token
			return
		}
		if c.api != nil {
			if rb, ok := a.RBAC[c.api.Client.ID]; ok && rb.AddPermissions {
				m["permissions"] = auth0PermissionList(rb, c.api.Client, c.user, c.client.Fault == faultAuth0MissingPermission)
			}
		}
	}
	if c.user == nil {
		return
	}
	if c.kind != claimsAccessToken && slices.Contains(strings.Fields(c.scope), "profile") {
		m["nickname"] = c.user.Username
		t := c.user.LastLogin
		if t.IsZero() {
			t = c.user.CreatedAt
		}
		m["updated_at"] = t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	if a.GroupsClaim != "" && len(c.user.Groups) > 0 {
		m[a.GroupsClaim] = slices.Clone(c.user.Groups)
	}
	if c.kind != claimsUserinfo && c.org != "" {
		auth0OrgClaims(a, c.org, c.client.Fault == faultAuth0WrongOrg, m)
	}
}

// auth0PermissionList is the permissions claim: every scope of the API that
// the user's groups grant, in the API's order; empty under
// auth0_missing_permission.
func auth0PermissionList(rb config.Auth0RBAC, api *store.Client, u *store.User, none bool) []string {
	out := []string{}
	if none {
		return out
	}
	perms := auth0Permissions(rb, u)
	for _, p := range api.APIScopes {
		if slices.Contains(perms, p) {
			out = append(out, p)
		}
	}
	return out
}

// auth0OrgClaims adds org_id, and org_name with organization names on;
// under auth0_wrong_org, another organization's.
func auth0OrgClaims(a *config.Auth0Settings, orgID string, wrong bool, m map[string]any) {
	id, name := orgID, ""
	if o := a.Org(orgID); o != nil {
		name = o.Name
	}
	if wrong {
		id, name = "org_idpifyWrongOrganization", "idpify-wrong-organization"
	}
	m["org_id"] = id
	if a.OrganizationNames {
		m["org_name"] = name
	}
}

// auth0OIDCScopes are the OIDC scopes an Auth0 token carries; IdPify's
// groups scope is not one (groups is a restricted claim in Auth0).
var auth0OIDCScopes = []string{"openid", "profile", "email", "offline_access"}

// auth0APIScope picks the API a token is for, as Auth0's audience
// parameter does. IdPify's own API scopes (api://<id>/<name>) still work
// without an audience. Otherwise the API is the audience parameter, or the
// default audience (not on refresh: a refresh token keeps the API it was
// issued for, and one issued without has none). The scope keeps the OIDC
// scopes and the requested scopes the API exposes, in request order, all of
// the API's when the client credentials or password grant asks for none,
// limited by role-based access control for a user. Without an API a user
// gets an opaque token (auth0AccessToken) and an app is refused.
func auth0APIScope(s *Server, r apiRequest) (*apiTarget, string, *oauthError) {
	own, oerr := s.resolveScope(r.scope)
	switch {
	case oerr != nil:
		return nil, "", oerr
	case own != nil && r.audience != "":
		return nil, "", &oauthError{400, "invalid_scope", fmt.Sprintf("name the API either with audience (%q) or with an IdPify API scope (%s), not both",
			r.audience, strings.Join(apiScopesIn(r.scope), " "))}
	case own != nil:
		// Roles limit an API's scopes however the API is named.
		if rb, ok := s.cfg.Auth0().RBAC[own.Client.ID]; ok && r.user != nil {
			perms := auth0Permissions(rb, r.user)
			own.Names = slices.DeleteFunc(own.Names, func(sc string) bool { return !slices.Contains(perms, sc) })
		}
		return own, r.scope, nil
	}
	a := s.cfg.Auth0()
	aud := r.audience
	if aud == "" && r.grant != "refresh_token" {
		aud = a.DefaultAudience
	}
	fields := strings.Fields(r.scope)
	var oidc []string
	for _, sc := range fields {
		if slices.Contains(auth0OIDCScopes, sc) && !slices.Contains(oidc, sc) {
			oidc = append(oidc, sc)
		}
	}
	if aud == "" {
		if r.grant == "client_credentials" {
			return nil, "", &oauthError{403, "access_denied", "Requests for the client credentials grant must include the audience parameter: the identifier (client_id) of an API, a client with api_scopes"}
		}
		return nil, strings.Join(oidc, " "), nil
	}
	api, err := s.store.Client(aud)
	if err != nil || len(api.APIScopes) == 0 {
		return nil, "", &oauthError{403, "access_denied", "Service not found: " + aud}
	}
	var asked []string
	for _, sc := range fields {
		if slices.Contains(api.APIScopes, sc) && !slices.Contains(asked, sc) {
			asked = append(asked, sc)
		}
	}
	if len(asked) == 0 && (r.grant == "client_credentials" || r.grant == "password") {
		asked = slices.Clone(api.APIScopes)
	}
	if rb, ok := a.RBAC[api.ID]; ok && r.user != nil {
		perms := auth0Permissions(rb, r.user)
		asked = slices.DeleteFunc(asked, func(sc string) bool { return !slices.Contains(perms, sc) })
	}
	if r.client != nil && r.client.Fault == faultAuth0MissingPermission {
		asked = nil
	}
	// The granted scope in request order (the API's scopes appended when
	// they were not asked for).
	var granted []string
	for _, sc := range fields {
		if (slices.Contains(oidc, sc) || slices.Contains(asked, sc)) && !slices.Contains(granted, sc) {
			granted = append(granted, sc)
		}
	}
	for _, sc := range asked {
		if !slices.Contains(granted, sc) {
			granted = append(granted, sc)
		}
	}
	t := &apiTarget{Client: api, ByAudience: true}
	for _, n := range api.APIScopes {
		if slices.Contains(asked, n) {
			t.Names = append(t.Names, n)
		}
	}
	return t, strings.Join(granted, " "), nil
}

// apiScopesIn are the scopes in scope that have the shape of IdPify's API
// scopes, for an error message.
func apiScopesIn(scope string) []string {
	var out []string
	for sc := range strings.FieldsSeq(scope) {
		if _, _, ok := apiScopeParts(sc); ok {
			out = append(out, sc)
		}
	}
	return out
}

// auth0Permissions are the permissions the user's groups grant under an
// API's role-based access control, in no particular order.
func auth0Permissions(rb config.Auth0RBAC, u *store.User) []string {
	var out []string
	for _, g := range u.Groups {
		for _, p := range rb.Roles[g] {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// auth0AccessToken shapes the access token as Auth0 does: a JWT for an API
// whose aud adds {issuer}userinfo when openid is granted, and an opaque
// token, good only at userinfo, for a user without an API. Under
// auth0_missing_audience it is a JWT for userinfo only, whatever was asked.
func auth0AccessToken(s *Server, c *store.Client, u *store.User, api *apiTarget, scope string) (any, bool) {
	userinfo := s.oidcIssuer + "userinfo"
	switch {
	case c.Fault == faultAuth0MissingAudience:
		return userinfo, false
	case api == nil:
		return nil, u != nil
	case slices.Contains(strings.Fields(scope), "openid"):
		return []string{api.Client.ID, userinfo}, false
	}
	return nil, false
}

// auth0GrantTypes are the gty values of Auth0's access tokens, by grant
// type; other grants have none.
var auth0GrantTypes = map[string]string{
	"client_credentials": "client-credentials",
	"password":           "password",
	"refresh_token":      "refresh_token",
}

// auth0Logout is Auth0's /v2/logout: it ends the session as /logout does.
// With client_id, returnTo must be one of that client's post-logout
// redirect URIs, and without returnTo the browser goes to the first of
// them; without client_id, returnTo must be one of the tenant's
// allowed_logout_urls. No state is added. A URL that is not allowed signs
// out without a redirect.
func (s *Server) auth0Logout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	returnTo, clientID := r.Form.Get("returnTo"), r.Form.Get("client_id")
	switch {
	case clientID != "":
		c, err := s.store.Client(clientID)
		switch {
		case err != nil:
			s.logoutRefused(w, r, "You were signed out, but client_id names no registered app, so you were not sent back.")
			return
		case returnTo == "" && len(c.PostLogoutRedirectURIs) > 0:
			returnTo = c.PostLogoutRedirectURIs[0]
		case returnTo != "" && !slices.Contains(c.PostLogoutRedirectURIs, returnTo):
			s.logoutRefused(w, r, "You were signed out, but returnTo is not a sign-out URL registered for this app, so you were not sent back. Add it to the app's post-logout redirect URIs.")
			return
		}
	case returnTo != "" && !slices.Contains(s.cfg.Auth0().AllowedLogoutURLs, returnTo):
		s.logoutRefused(w, r, "You were signed out, but returnTo is not in emulate.auth0.allowed_logout_urls, so you were not sent back. Add it there, or send the app's client_id.")
		return
	}
	s.logoutTo(w, r, returnTo)
}

// auth0OIDCLogout is Auth0's /oidc/logout, RP-initiated logout with
// Auth0's rules on top of /logout's: a client_id that differs from the ID
// token hint's aud is refused before the session ends, and without a hint
// or client_id the post-logout URI must be one of the tenant's
// allowed_logout_urls. logout_hint, federated and ui_locales are accepted
// and ignored.
func (s *Server) auth0OIDCLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := r.Form
	hintAud := ""
	if hint := f.Get("id_token_hint"); hint != "" {
		if _, claims, err := s.verifyIDTokenHint(hint); err == nil && claims["iss"] == s.oidcIssuer {
			hintAud, _ = claims["aud"].(string)
		}
	}
	if c := f.Get("client_id"); c != "" && hintAud != "" && c != hintAud {
		s.renderError(w, r, http.StatusBadRequest, "Not signed out",
			fmt.Sprintf("client_id %q is not the app the id_token_hint was issued to (%q). Send the same app's client_id, or leave it out. You are still signed in.", c, hintAud))
		return
	}
	to := f.Get("post_logout_redirect_uri")
	if to == "" || f.Get("client_id") != "" || hintAud != "" {
		s.handleLogout(w, r)
		return
	}
	if !slices.Contains(s.cfg.Auth0().AllowedLogoutURLs, to) {
		s.logoutRefused(w, r, "You were signed out, but post_logout_redirect_uri is not in emulate.auth0.allowed_logout_urls, so you were not sent back. Add it there, or send the app's client_id or an id_token_hint.")
		return
	}
	u, _ := url.Parse(to)
	if st := f.Get("state"); st != "" {
		q := u.Query()
		q.Set("state", st)
		u.RawQuery = q.Encode()
	}
	s.logoutTo(w, r, u.String())
}

// crossSiteNote is said, in the startup log and on the overview, when the
// Auth0 profile runs over http: the session cookie stays SameSite=Lax.
const crossSiteNote = "silent authentication across sites needs an https issuer"

// sessionCookieNote is the overview's session cookie row under the Auth0
// profile.
func sessionCookieNote(s *Server) string {
	if s.sessionSameSite() == http.SameSiteNoneMode {
		return "SameSite=None; Secure"
	}
	return "SameSite=Lax: " + crossSiteNote
}
