package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// The Azure AD B2C profile: the tenant issuer {issuer}/{tenant_id}/v2.0/,
// B2C's paths for every configured policy (user flow or custom policy) and
// both tenant segments, with the policy in the path or in p, per-policy
// discovery, B2C's claims, API scopes in B2C's form, codes and refresh
// tokens bound to their policy, and AADB2C error codes at the token paths.
// The settings come from cfg.B2C().
var b2cProfile = profile{
	name:  config.ProfileB2C,
	label: "Azure AD B2C",
	issuer: func(cfg *config.Config) string {
		return cfg.Issuer + "/" + cfg.B2C().TenantID + "/v2.0/"
	},
	routes:   b2cRoutes,
	policy:   b2cPolicyOf,
	overview: b2cOverview,
	claims:   b2cClaims,
	fault:    b2cFault,
	faults: []option{
		{faultB2CWrongPolicy, "B2C: tfp names another policy"},
		{faultB2CACRPolicy, "B2C: the policy in acr instead of tfp"},
	},
	// AADB2C codes at the token paths; a cancelled sign-in is
	// access_denied with AADB2C90091.
	errorForm: b2cErrorForm,
	cancelParams: func(s *Server) map[string]string {
		return map[string]string{"error": "access_denied", "error_description": s.b2cDescription("90091", "The user has cancelled entering self-asserted information.")}
	},
	tokenResponse: b2cTokenResponse,
	// API scopes are https://{tenant}.onmicrosoft.com/{api}/{scope}.
	apiScopePrefix: func(s *Server) string { return "https://" + s.cfg.B2C().Tenant + ".onmicrosoft.com/" },
	// Object IDs, as Entra's, from the tenant ID.
	subject: func(s *Server, id string) string { return objectID(s.cfg.B2C().TenantID, id) },
	userBySubject: func(s *Server, sub string) (*store.User, error) {
		// A test IdP has few users, so a scan is fine.
		for _, u := range s.store.Users() {
			if objectID(s.cfg.B2C().TenantID, u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
	externalID: func(s *Server, u *store.User) string { return objectID(s.cfg.B2C().TenantID, u.ID) },
	// B2C has the code, refresh and client credentials grants (ROPC only
	// through a ROPC user flow), and no DPoP.
	grants: []string{"authorization_code", "refresh_token", "client_credentials"},
	noDiscovery: []string{"grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint",
		"pushed_authorization_request_endpoint", "require_pushed_authorization_requests", "userinfo_endpoint"},
	noDPoP: true,
}

// b2cSegments are the tenant segments B2C's paths accept: the tenant's
// domain name and its ID.
func b2cSegments(s *Server) []string {
	b := s.cfg.B2C()
	return []string{"/" + b.Tenant + ".onmicrosoft.com", "/" + b.TenantID}
}

// b2cSpellings are the path spellings of a policy: as configured, and in
// lower case (Microsoft's documentation uses both).
func b2cSpellings(policy string) []string {
	if l := strings.ToLower(policy); l != policy {
		return []string{policy, l}
	}
	return []string{policy}
}

// b2cRoutes are B2C's paths, all literal: per tenant segment, the policy
// forms for every configured policy and the forms with the policy in p.
func b2cRoutes(s *Server) []route {
	var rs []route
	for _, seg := range b2cSegments(s) {
		var bases []string
		for _, p := range s.cfg.B2C().Policies {
			for _, sp := range b2cSpellings(p) {
				bases = append(bases, seg+"/"+sp)
			}
		}
		for _, base := range bases {
			rs = append(rs, route{"GET " + base + "/v2.0/.well-known/openid-configuration", s.b2cDiscovery(seg), "/.well-known/openid-configuration"})
		}
		// The forms with the policy in p share the handlers.
		for _, base := range append(bases, seg) {
			rs = append(rs,
				route{base + "/oauth2/v2.0/authorize", s.handleAuthorize, ""},
				route{"POST " + base + "/oauth2/v2.0/token", s.handleToken, "/token"},
				route{base + "/oauth2/v2.0/logout", s.handleLogout, ""},
				route{"GET " + base + "/discovery/v2.0/keys", s.handleJWKS, "/jwks"},
			)
		}
		rs = append(rs, route{"GET " + seg + "/v2.0/.well-known/openid-configuration", s.b2cDiscovery(seg), "/.well-known/openid-configuration"})
	}
	return rs
}

// b2cPolicyOf is the policy a request at B2C's paths names, in its
// configured spelling: the path's policy segment, else the p parameter
// (ignoring case). ok is false when it names none or an unknown one.
func b2cPolicyOf(s *Server, r *http.Request) (string, bool) {
	rest := r.URL.Path
	for _, seg := range b2cSegments(s) {
		if after, found := strings.CutPrefix(r.URL.Path, seg+"/"); found {
			rest = after
			break
		}
	}
	name, _, _ := strings.Cut(rest, "/")
	if name == "oauth2" || name == "v2.0" || name == "discovery" {
		name = r.URL.Query().Get("p")
	}
	for _, p := range s.cfg.B2C().Policies {
		if strings.EqualFold(p, name) {
			return p, true
		}
	}
	return "", false
}

// b2cDiscovery serves a policy's discovery document for the tenant
// segment seg: the tenant issuer and the policy's endpoints, in the
// policy form. The policy is the path's, or p's.
func (s *Server) b2cDiscovery(seg string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		policy, ok := b2cPolicyOf(s, r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		// The path's spelling when it has one.
		if strings.HasPrefix(r.URL.Path, seg+"/") {
			if sp, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, seg+"/"), "/"); strings.EqualFold(sp, policy) {
				policy = sp
			}
		}
		base := s.cfg.Issuer + seg + "/" + policy
		doc := s.discoveryDoc(s.oidcIssuer, base+"/oauth2/v2.0/authorize", base+"/oauth2/v2.0/token",
			base+"/oauth2/v2.0/logout", base+"/discovery/v2.0/keys", "")
		s.providerDiscovery(doc)
		writeJSON(w, http.StatusOK, doc)
	}
}

// b2cOverview lists the issuer and every policy's discovery URL.
func b2cOverview(s *Server) []option {
	rows := []option{{s.oidcIssuer, "B2C issuer"}}
	seg := b2cSegments(s)[0]
	for _, p := range s.cfg.B2C().Policies {
		rows = append(rows, option{s.cfg.Issuer + seg + "/" + p + "/v2.0/.well-known/openid-configuration", "Discovery of " + p})
	}
	return rows
}

// policyMismatch refuses, at the provider's token paths under a profile
// with policies, a code or refresh token issued at another policy (or at
// IdPify's own paths, policy ""): B2C's AADB2C90088.
func (s *Server) policyMismatch(r *http.Request, policy string) *oauthError {
	if s.prof.policy == nil || !s.onProviderSurface(r) {
		return nil
	}
	want, _ := s.prof.policy(s, r)
	if want == policy && want != "" {
		return nil
	}
	return &oauthError{http.StatusBadRequest, "invalid_grant",
		fmt.Sprintf("AADB2C90088: The provided grant has not been issued for this endpoint. Actual Value : %s and Expected Value : %s", policy, want)}
}

// b2cClaims are B2C's claims: ver 1.0, the object ID in oid (and sub,
// through the subject hook), the policy in tfp or acr, emails and the
// name parts in the ID token, scp and azp in API access tokens; no email,
// preferred_username, groups or IdPify's acr.
func b2cClaims(s *Server, c claimCtx, m map[string]any) {
	if c.kind == claimsUserinfo {
		return
	}
	b := s.cfg.B2C()
	for _, k := range []string{"email", "email_verified", "preferred_username", "groups", "acr"} {
		delete(m, k)
	}
	m["ver"] = "1.0"
	if c.api != nil && c.client != nil {
		m["scp"], m["azp"] = c.scope, c.client.ID
	}
	if c.user == nil {
		return
	}
	m["oid"] = objectID(b.TenantID, c.user.ID)
	if c.policy != "" {
		m[b.PolicyClaim] = c.policy
	}
	if c.user.Name != "" {
		m["name"] = c.user.Name
	}
	if c.kind != claimsIDToken {
		return
	}
	if c.user.Email != "" {
		m["emails"] = []string{c.user.Email}
	}
	first, last := appleName(c.user)
	if first != "" {
		m["given_name"] = first
	}
	if last != "" {
		m["family_name"] = last
	}
}

// b2cTokenResponse adds B2C's token response members: not_before and
// expires_on (Unix times), id_token_expires_in, and with a refresh token
// refresh_token_expires_in.
func b2cTokenResponse(s *Server, resp map[string]any, _ string, refreshTTL time.Duration) {
	now := s.now().Unix()
	resp["not_before"] = now
	if n, ok := resp["expires_in"].(int); ok {
		resp["expires_on"] = now + int64(n)
	}
	if _, ok := resp["id_token"]; ok {
		resp["id_token_expires_in"] = int(s.cfg.Tokens.IDTokenTTL.Seconds())
	}
	if _, ok := resp["refresh_token"]; ok {
		resp["refresh_token_expires_in"] = int(refreshTTL.Seconds())
	}
}

// b2cCodes are the AADB2C codes of the refusals at B2C's token paths by
// OAuth error. Microsoft documents the codes, not which error each comes
// with; the descriptions after them are IdPify's.
var b2cCodes = map[string]string{
	"invalid_grant":          "90080",
	"invalid_client":         "90081",
	"invalid_request":        "90083",
	"unsupported_grant_type": "90086",
	"invalid_scope":          "90117",
}

// b2cDescription is B2C's error description: "AADB2C<code>: " and the
// text (unless the text already starts with its code), then the
// correlation ID and timestamp lines.
func (s *Server) b2cDescription(code, text string) string {
	if !strings.HasPrefix(text, "AADB2C") && code != "" {
		text = "AADB2C" + code + ": " + text
	}
	return text + "\r\nCorrelation ID: " + randomUUID() + "\r\nTimestamp: " + s.now().UTC().Format("2006-01-02 15:04:05Z") + "\r\n"
}

// b2cErrorForm is B2C's token-path error: the same status and error, and
// the description in B2C's form.
func b2cErrorForm(s *Server, status int, code, desc string) (int, any) {
	return status, map[string]string{"error": code, "error_description": s.b2cDescription(b2cCodes[code], desc)}
}

// The B2C profile's faults; they have no effect under another profile.
const (
	// faultB2CWrongPolicy names another policy in the policy claim.
	faultB2CWrongPolicy = "b2c_wrong_policy"
	// faultB2CACRPolicy puts the policy in acr, the older policies' form,
	// instead of tfp.
	faultB2CACRPolicy = "b2c_acr_policy"
)

// b2cFault applies the B2C faults to tokens.
func b2cFault(s *Server, c claimCtx, m map[string]any) {
	if c.client == nil || c.kind == claimsUserinfo {
		return
	}
	claim := s.cfg.B2C().PolicyClaim
	switch c.client.Fault {
	case faultB2CWrongPolicy:
		if _, ok := m[claim]; ok {
			m[claim] = "B2C_1_wrong_policy"
		}
	case faultB2CACRPolicy:
		if v, ok := m["tfp"]; ok {
			delete(m, "tfp")
			m["acr"] = v
		}
	}
}
