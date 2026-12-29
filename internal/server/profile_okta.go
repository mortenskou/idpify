package server

import (
	"crypto/sha256"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The Okta profile: one authorization server, a custom one
// ({issuer}/oauth2/{id}, "default" when not set) or the org authorization
// server (the configured issuer), with Okta's /v1/ endpoint paths, user and
// org IDs, and token claims. The settings come from
// cfg.OktaAuthorizationServer, cfg.OktaAudience and cfg.OktaGroupsFilter.
var oktaProfile = profile{
	name:  config.ProfileOkta,
	label: "Okta",
	// Okta wants the registered port of a loopback redirect URI.
	loopback: loopbackExact,
	// Okta's rate limit headers and its E0000047 error.
	rateLimitHeaders: "X-Rate-Limit-",
	rateLimitBody:    oktaRateLimitBody,
	// Okta's password policies hide lockout failures by default.
	hideLockout: true,
	// Okta: suspending keeps app assignments; tokens are revoked only
	// when an administrator clears the sessions with oauthTokens.
	reenableKeepsRefresh: true,
	issuer: func(cfg *config.Config) string {
		if as := cfg.OktaAuthorizationServer(); as != config.OktaOrg {
			return cfg.Issuer + "/oauth2/" + as
		}
		return "" // the org authorization server: the configured issuer
	},
	routes: oktaRoutes,
	device: oktaDevice,
	claims: oktaClaims,
	overview: func(s *Server) []option {
		rows := []option{
			{s.oidcIssuer, "Okta issuer"},
			{s.oidcIssuer + "/.well-known/openid-configuration", "Okta discovery"},
		}
		if aud := s.cfg.OktaAudience(); aud != "" {
			rows = append(rows, option{aud, "Okta access-token audience"})
		}
		return rows
	},
	// The ID token is addressed to the client; an access token to the
	// authorization server's audience (the org URL for the org one), or
	// to the IdPify API a scope names.
	audience: func(s *Server, kind claimKind, c *store.Client, _ *store.User, api *apiTarget, def string) (string, bool) {
		switch {
		case kind == claimsIDToken || api != nil:
			return def, true
		case s.cfg.OktaAuthorizationServer() == config.OktaOrg:
			return s.cfg.Issuer, true
		}
		return s.cfg.OktaAudience(), true
	},
	subject: func(s *Server, id string) string { return oktaUserID(id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if oktaUserID(u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
	// An access token's sub is the username; its uid names the user.
	tokenUser: func(s *Server, claims map[string]any) (*store.User, error) {
		uid, _ := claims["uid"].(string)
		return s.userBySubject(uid)
	},
	// Introspection names the user by username too, as Okta's does.
	introspect: func(s *Server, out map[string]any) {
		if u, err := s.tokenUser(out); err == nil {
			out["username"] = u.Username
		}
	},
	// Okta has every grant IdPify has, but not its on-behalf-of form, and
	// its token exchange grants no offline_access or OIDC scopes. Under
	// the org authorization server root discovery is Okta's.
	grantCheck:   oktaGrantCheck,
	hiddenGrants: []string{jwtBearerGrantType},
	providerRoot: func(s *Server) []string {
		if s.cfg.OktaAuthorizationServer() == config.OktaOrg {
			return []string{discoveryPath, oauthMetadataPath}
		}
		return nil
	},
	faults: []option{
		{faultOktaScpString, "Okta: scp as a space-separated string"},
		{faultOktaMissingGroups, "Okta: ID token without groups"},
	},
}

// oktaOIDCScopes are the OpenID Connect scopes Okta's token exchange
// refuses, with offline_access.
var oktaOIDCScopes = []string{"openid", "profile", "email", "address", "phone", "offline_access"}

// oktaGrantCheck refuses at Okta's paths what Okta's grants do not take:
// on-behalf-of (Okta's jwt-bearer grant validates an assertion of another
// kind) and an RFC 8693 exchange asking for offline_access or an OIDC
// scope. The descriptions are IdPify's.
func oktaGrantCheck(_ *Server, f url.Values) *oauthError {
	switch f.Get("grant_type") {
	case jwtBearerGrantType:
		if f.Get("requested_token_use") != "" {
			return &oauthError{400, "invalid_grant", "Okta has no on-behalf-of grant: the assertion is not a JWT this grant accepts"}
		}
	case tokenExchangeGrantType:
		for sc := range strings.FieldsSeq(f.Get("scope")) {
			if slices.Contains(oktaOIDCScopes, sc) {
				return &oauthError{400, "invalid_scope", "Okta's token exchange cannot grant offline_access or OpenID Connect scopes such as " + sc}
			}
		}
	}
	return nil
}

// The Okta profile's faults; they have no effect under another profile.
const (
	// faultOktaScpString writes the access token's scp as a string, so
	// scp.includes("admin") becomes a substring test.
	faultOktaScpString = "okta_scp_string"
	// faultOktaMissingGroups leaves groups out of the ID token, as Okta's
	// thin ID tokens do; userinfo and the access token keep them.
	faultOktaMissingGroups = "okta_missing_groups"
)

// oktaPrefix is where the authorization server's paths start: /oauth2/{id}
// for a custom authorization server, /oauth2 for the org one.
func oktaPrefix(cfg *config.Config) string {
	if as := cfg.OktaAuthorizationServer(); as != config.OktaOrg {
		return "/oauth2/" + as
	}
	return "/oauth2"
}

// oktaRoutes are the authorization server's endpoints, all literal (the ID
// is letters and digits), so any other ID or version is 404. Each answers
// CORS as the root path it stands for, apart from the authorization and
// logout endpoints, which a browser navigates to.
func oktaRoutes(s *Server) []route {
	p := oktaPrefix(s.cfg) + "/v1/"
	rs := []route{
		{p + "authorize", s.handleAuthorize, ""},
		{"POST " + p + "token", s.handleToken, "/token"},
		{p + "userinfo", s.handleUserinfo, "/userinfo"},
		{"POST " + p + "introspect", s.handleIntrospect, "/introspect"},
		{"POST " + p + "revoke", s.handleRevoke, "/revoke"},
		{"POST " + p + "par", s.handlePAR, "/par"},
		{"GET " + p + "keys", s.handleJWKS, "/jwks"},
		{p + "logout", s.oktaLogout, ""},
	}
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST " + p + "device/authorize", s.handleDeviceAuthorization, "/device_authorization"})
	}
	// The org authorization server's discovery is the root's, which has
	// its issuer already.
	if as := s.cfg.OktaAuthorizationServer(); as != config.OktaOrg {
		pre := oktaPrefix(s.cfg)
		rs = append(rs,
			route{"GET " + pre + "/.well-known/openid-configuration", s.oktaDiscovery, "/.well-known/openid-configuration"},
			route{"GET " + pre + "/.well-known/oauth-authorization-server", s.oktaDiscovery, "/.well-known/oauth-authorization-server"},
			route{"GET /.well-known/oauth-authorization-server/oauth2/" + as, s.oktaDiscovery, "/.well-known/oauth-authorization-server"},
		)
	}
	return rs
}

// oktaDiscovery serves a custom authorization server's discovery document
// and OAuth metadata: the root document with every endpoint the profile
// has under {issuer}/oauth2/{id}/v1/. CIBA and registration stay at the
// root, which serves them for every issuer.
func (s *Server) oktaDiscovery(w http.ResponseWriter, r *http.Request) {
	v1 := s.oidcIssuer + "/v1/"
	doc := s.discoveryDoc(s.oidcIssuer, v1+"authorize", v1+"token", v1+"logout", v1+"keys", v1+"device/authorize")
	doc["userinfo_endpoint"], doc["introspection_endpoint"], doc["revocation_endpoint"] = v1+"userinfo", v1+"introspect", v1+"revoke"
	doc["pushed_authorization_request_endpoint"] = v1 + "par"
	s.providerDiscovery(doc)
	writeJSON(w, http.StatusOK, doc)
}

// base62 are the digits of Okta-style IDs: digits, upper case, lower case.
const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// oktaID is an Okta-style ID: prefix and the first 17 base62 digits of
// SHA-256 over a domain label, the prefix and name. 17 digits are about
// 101 bits, so two names do not meet in practice.
func oktaID(prefix, name string) string {
	sum := sha256.Sum256([]byte("idpify-okta\x00" + prefix + "\x00" + name))
	n, d, r := new(big.Int).SetBytes(sum[:]), big.NewInt(62), new(big.Int)
	var digits []byte
	for n.Sign() > 0 {
		n.DivMod(n, d, r)
		digits = append(digits, base62[r.Int64()])
	}
	for len(digits) < 43 { // 62^43 > 2^256: leading zeros
		digits = append(digits, '0')
	}
	var b strings.Builder
	b.WriteString(prefix)
	for i := len(digits) - 1; i >= len(digits)-17; i-- {
		b.WriteByte(digits[i])
	}
	return b.String()
}

// oktaUserForm is an Okta user ID: 00u and 17 letters and digits.
var oktaUserForm = regexp.MustCompile(`^00u[A-Za-z0-9]{17}$`)

// oktaUserID is a user's Okta user ID: the IdPify user ID when it already
// has Okta's form (so fixtures can hold real-looking IDs), otherwise one
// derived from the user ID alone, as Okta's user IDs are org-wide.
func oktaUserID(id string) string {
	if oktaUserForm.MatchString(id) {
		return id
	}
	return oktaID("00u", id)
}

// oktaClaims adds Okta's claims. ID tokens: ver, idp the org ID and an
// ID. jti (sub, the Okta user ID, comes from the subject hook). Access
// tokens: ver, an AT. jti, cid, scp as an array (a string under
// okta_scp_string) and, for a user, uid and sub the username. Both and
// userinfo: the filtered groups. It runs after the custom claims, so none
// of them can be overridden.
func oktaClaims(s *Server, c claimCtx, m map[string]any) {
	switch c.kind {
	case claimsIDToken:
		m["ver"], m["idp"], m["jti"] = 1, oktaID("00o", s.cfg.Issuer), "ID."+store.RandomToken(16)
	case claimsAccessToken:
		m["ver"], m["jti"], m["cid"] = 1, "AT."+store.RandomToken(16), c.client.ID
		scp := strings.Fields(c.scope)
		if scp == nil {
			scp = []string{}
		}
		m["scp"] = scp
		if c.client.Fault == faultOktaScpString {
			m["scp"] = strings.Join(scp, " ")
		}
		if c.user != nil {
			m["uid"], m["sub"] = oktaUserID(c.user.ID), c.user.Username
		}
	}
	if c.user == nil {
		return // an app-only token
	}
	// groups come with Okta's groups scope only (IdPify's profile scope
	// brings them without the profile), filtered, and are left out when
	// none match, and from the ID token under okta_missing_groups.
	delete(m, "groups")
	if slices.Contains(strings.Fields(c.scope), "groups") {
		thin := c.kind == claimsIDToken && c.client.Fault == faultOktaMissingGroups
		if g := oktaGroups(s, c.user); len(g) > 0 && !thin {
			m["groups"] = g
		}
	}
}

// oktaGroups are the user's groups whose whole name matches the groups
// filter, in the user's order.
func oktaGroups(s *Server, u *store.User) []string {
	f := s.cfg.OktaGroupsFilter()
	var out []string
	for _, g := range u.Groups {
		if f != nil && f.MatchString(g) {
			out = append(out, g)
		}
	}
	return out
}

// oktaLogout is the authorization server's logout endpoint. As Okta's, it
// needs an id_token_hint: an ID token of this issuer (expired is fine)
// whose sub is the signed-in user. Anything else is refused and the
// session kept; then it is IdPify's logout, which reads
// post_logout_redirect_uri and state.
func (s *Server) oktaLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if msg := s.oktaHintProblem(r, r.Form.Get("id_token_hint")); msg != "" {
		s.renderError(w, r, http.StatusBadRequest, "Not signed out", msg)
		return
	}
	s.handleLogout(w, r)
}

// oktaHintProblem says what is wrong with a logout's id_token_hint, or ""
// when it may end the browser's session.
func (s *Server) oktaHintProblem(r *http.Request, hint string) string {
	if hint == "" {
		return "This sign-out needs an id_token_hint: send the ID token the app got for this user, as Okta's logout endpoint requires. You are still signed in."
	}
	h, claims, err := s.verifyIDTokenHint(hint)
	if err != nil || h.Typ != "JWT" || claims["iss"] != s.oidcIssuer {
		return "The id_token_hint is not an ID token this authorization server issued (its signature, type or issuer is wrong). Send the ID token the app got from " + s.oidcIssuer + ". You are still signed in."
	}
	if sess, _ := s.currentSession(r); sess != nil && claims["sub"] != s.subjectOf(sess.UserID) {
		return "The id_token_hint names another user than the one signed in. Send the ID token of the signed-in user. You are still signed in."
	}
	return ""
}
