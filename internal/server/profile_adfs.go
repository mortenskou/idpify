package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// The AD FS profile: AD FS's paths under /adfs/, the ID token issuer
// {issuer}/adfs and the access token issuer http://{host}/adfs/services/trust
// (also the SAML entity ID), pairwise subjects, AD FS's claims, the
// resource parameter with urn:microsoft:userinfo as the default audience,
// and SAML at /adfs/ls/. The settings come from cfg.ADFS().
var adfsProfile = profile{
	name:         config.ProfileADFS,
	label:        "AD FS",
	issuer:       func(cfg *config.Config) string { return cfg.Issuer + "/adfs" },
	accessIssuer: adfsAccessIssuer,
	routes:       adfsRoutes,
	overview:     adfsOverview,
	claims:       adfsClaims,
	// The user of an access token is found from its pairwise sub and
	// client.
	tokenUser: func(s *Server, claims map[string]any) (*store.User, error) {
		client, _ := claims["client_id"].(string)
		sub, _ := claims["sub"].(string)
		for _, u := range s.store.Users() {
			if adfsPairwise(client, u.ID) == sub {
				return u, nil
			}
		}
		return nil, store.ErrNotFound
	},
	// A token without an API is for userinfo.
	audience: func(s *Server, kind claimKind, c *store.Client, u *store.User, api *apiTarget, def string) (string, bool) {
		if kind == claimsAccessToken && api == nil {
			return adfsUserinfoAudience, true
		}
		return def, true
	},
	extraScopes: []string{"allatclaims"},
	fault:       adfsFault,
	faults: []option{
		{faultADFSAccessIssuer, "AD FS: access token iss is the ID token issuer"},
		{faultADFSNoUPN, "AD FS: no upn claim"},
	},
	samlIssuer:           adfsAccessIssuer,
	samlAttrs:            adfsSAMLAttrs,
	logoutToRedirectURIs: true,
	resource:             true,
	// Userinfo takes only tokens for urn:microsoft:userinfo, and answers
	// sub only at /adfs/userinfo.
	userinfoAudience: func(s *Server, aud any) error {
		if !audienceHas(aud, []string{adfsUserinfoAudience}) {
			return fmt.Errorf("MSIS9921: Received invalid UserInfo request. Audience '%v' in the access token is not same as the identifier of the UserInfo relying party trust '%s'.", aud, adfsUserinfoAudience)
		}
		return nil
	},
	userinfoShape: func(path string) func(map[string]any) map[string]any {
		if path != "/adfs/userinfo" {
			return nil
		}
		return func(m map[string]any) map[string]any { return map[string]any{"sub": m["sub"]} }
	},
	// Refresh tokens are multi-resource and not used up; the response
	// names the resource.
	reuseRefresh:  true,
	tokenResponse: adfsTokenResponse,
	// AD FS's grants: code, refresh, client credentials, password, device
	// code (the code also sent as code, as AD FS's documentation has it)
	// and on-behalf-of.
	grants: []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, jwtBearerGrantType},
	grantCheck: func(_ *Server, f url.Values) *oauthError {
		if f.Get("grant_type") == deviceGrantType && !f.Has("device_code") && f.Has("code") {
			f.Set("device_code", f.Get("code"))
		}
		return nil
	},
	// A failed client authentication is MSIS9622; other errors keep their
	// wording, as Microsoft publishes no catalogue of the MSIS codes.
	errorForm: func(_ *Server, status int, code, desc string) (int, any) {
		if code == "invalid_client" {
			desc = "MSIS9622: Client authentication failed. Please verify the credential provided for client authentication is valid."
		}
		return status, map[string]string{"error": code, "error_description": desc}
	},
	// AD FS has no introspection, revocation, registration, PAR or DPoP.
	noDiscovery: []string{"introspection_endpoint", "revocation_endpoint", "registration_endpoint",
		"pushed_authorization_request_endpoint", "require_pushed_authorization_requests"},
	noDPoP: true,
}

// adfsUserinfoAudience is AD FS's default resource, the only audience its
// userinfo endpoint accepts.
const adfsUserinfoAudience = "urn:microsoft:userinfo"

// adfsAccessIssuer is the access token issuer and SAML entity ID: the
// Federation Service Identifier http://{host}/adfs/services/trust.
func adfsAccessIssuer(s *Server) string {
	host := ""
	if u, err := url.Parse(s.cfg.Issuer); err == nil {
		host = u.Hostname()
	}
	return "http://" + host + "/adfs/services/trust"
}

// adfsPairwise is AD FS's pairwise subject of a user for a client.
func adfsPairwise(clientID, userID string) string {
	h := sha256.Sum256([]byte(clientID + "\x00" + userID))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// adfsRoutes are AD FS's paths; the authorization and token paths also
// with AD FS's trailing slash.
func adfsRoutes(s *Server) []route {
	rs := []route{
		{"GET /adfs/.well-known/openid-configuration", s.adfsDiscovery, "/.well-known/openid-configuration"},
		{"/adfs/oauth2/authorize", s.handleAuthorize, ""},
		{"/adfs/oauth2/authorize/{$}", s.handleAuthorize, ""},
		{"POST /adfs/oauth2/token", s.handleToken, "/token"},
		{"POST /adfs/oauth2/token/{$}", s.handleToken, "/token"},
		{"/adfs/oauth2/logout", s.handleLogout, ""},
		{"/adfs/userinfo", s.handleUserinfo, "/userinfo"},
		{"GET /adfs/discovery/keys", s.handleJWKS, "/jwks"},
	}
	rs = append(rs,
		route{"/adfs/ls/{$}", s.samlByMessage, ""},
		route{"GET /FederationMetadata/2007-06/FederationMetadata.xml", s.outageWrap("saml_metadata", s.handleSAMLMetadata), ""})
	if s.cfg.DeviceFlow.Enabled {
		rs = append(rs, route{"POST /adfs/oauth2/devicecode", s.handleDeviceAuthorization, "/device_authorization"})
	}
	return rs
}

// adfsDiscovery is AD FS's discovery document.
func (s *Server) adfsDiscovery(w http.ResponseWriter, r *http.Request) {
	base := s.cfg.Issuer + "/adfs"
	doc := s.discoveryDoc(s.oidcIssuer, base+"/oauth2/authorize/", base+"/oauth2/token/", base+"/oauth2/logout",
		base+"/discovery/keys", base+"/oauth2/devicecode")
	doc["userinfo_endpoint"] = base + "/userinfo"
	doc["access_token_issuer"] = adfsAccessIssuer(s)
	doc["microsoft_multi_refresh_token"] = true
	doc["capabilities"] = []string{}
	doc["subject_types_supported"] = []string{"pairwise"}
	s.providerDiscovery(doc)
	writeJSON(w, http.StatusOK, doc)
}

// adfsOverview lists both issuers and the discovery and metadata URLs.
func adfsOverview(s *Server) []option {
	return []option{
		{s.oidcIssuer, "AD FS issuer (ID tokens)"},
		{adfsAccessIssuer(s), "Access token issuer and SAML entity ID"},
		{s.cfg.Issuer + "/adfs/.well-known/openid-configuration", "Discovery"},
		{s.cfg.Issuer + "/FederationMetadata/2007-06/FederationMetadata.xml", "Federation metadata"},
	}
}

// adfsUserClaims are the claims AD FS's usual claim rules send about the
// user: email, group (a string for one) and role.
func adfsUserClaims(u *store.User) map[string]any {
	m := map[string]any{}
	if u.Email != "" {
		m["email"] = u.Email
	}
	switch len(u.Groups) {
	case 0:
	case 1:
		m["group"] = u.Groups[0]
	default:
		m["group"] = u.Groups
	}
	if r, ok := u.Claims["roles"]; ok {
		m["role"] = r
	}
	return m
}

// adfsClaims are AD FS's claims: a pairwise sub; upn, unique_name and sid
// in ID tokens, whose user claims come only with allatclaims; appid,
// apptype, ver, scp, authmethod and the user claims in access tokens.
func adfsClaims(s *Server, c claimCtx, m map[string]any) {
	if c.user != nil && c.client != nil {
		m["sub"] = adfsPairwise(c.client.ID, c.user.ID)
	}
	if c.kind == claimsUserinfo {
		return
	}
	domain := s.cfg.ADFS().Domain
	netbios, _, _ := strings.Cut(domain, ".")
	if c.user != nil {
		m["upn"] = c.user.Username + "@" + domain
		m["unique_name"] = strings.ToUpper(netbios) + `\` + c.user.Username
	}
	scopes := strings.Fields(c.scope)
	if c.kind == claimsIDToken {
		for _, k := range []string{"email", "email_verified", "name", "given_name", "family_name", "preferred_username", "groups", "acr", "amr"} {
			delete(m, k)
		}
		if c.user != nil && hasScope(scopes, "allatclaims") {
			for k, v := range adfsUserClaims(c.user) {
				m[k] = v
			}
		}
		return
	}
	m["ver"] = "1.0"
	if c.client != nil {
		m["appid"] = c.client.ID
		m["apptype"] = "Confidential"
		if c.client.Public {
			m["apptype"] = "Public"
		}
	}
	if c.user == nil {
		return
	}
	var scp []string
	for _, sc := range scopes {
		if sc != "allatclaims" && sc != "offline_access" {
			scp = append(scp, sc)
		}
	}
	if len(scp) == 0 {
		scp = []string{"openid"}
	}
	m["scp"] = strings.Join(scp, " ")
	m["authmethod"] = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	if amrHas(m["amr"], "mfa") {
		m["authmethod"] = "http://schemas.microsoft.com/claims/multipleauthn"
	}
	for k, v := range adfsUserClaims(c.user) {
		m[k] = v
	}
}

// hasScope reports whether scopes has sc.
func hasScope(scopes []string, sc string) bool {
	for _, x := range scopes {
		if x == sc {
			return true
		}
	}
	return false
}

// amrHas reports whether an amr claim value has v.
func amrHas(amr any, v string) bool {
	switch a := amr.(type) {
	case []string:
		for _, x := range a {
			if x == v {
				return true
			}
		}
	case []any:
		for _, x := range a {
			if x == v {
				return true
			}
		}
	}
	return false
}

// adfsTokenResponse adds AD FS's token response members: resource, the
// access token's audience, and with a refresh token
// refresh_token_expires_in.
func adfsTokenResponse(s *Server, resp map[string]any, _ string, refreshTTL time.Duration) {
	if at, ok := resp["access_token"].(string); ok {
		if parts := strings.Split(at, "."); len(parts) == 3 {
			var claims struct {
				Aud any `json:"aud"`
			}
			if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil && json.Unmarshal(b, &claims) == nil && claims.Aud != nil {
				resp["resource"] = claims.Aud
			}
		}
	}
	if _, ok := resp["refresh_token"]; ok {
		resp["refresh_token_expires_in"] = int(refreshTTL.Seconds())
	}
}

// The AD FS profile's faults; they have no effect under another profile.
const (
	// faultADFSAccessIssuer gives access tokens the ID token issuer, for
	// apps that must check access tokens against access_token_issuer.
	faultADFSAccessIssuer = "adfs_access_issuer"
	// faultADFSNoUPN leaves upn out of every token.
	faultADFSNoUPN = "adfs_no_upn"
)

// adfsFault applies the AD FS faults to tokens.
func adfsFault(s *Server, c claimCtx, m map[string]any) {
	if c.client == nil || c.kind == claimsUserinfo {
		return
	}
	switch c.client.Fault {
	case faultADFSAccessIssuer:
		if c.kind == claimsAccessToken {
			m["iss"] = s.oidcIssuer
		}
	case faultADFSNoUPN:
		delete(m, "upn")
	}
}

// AD FS's claim types in SAML assertions.
const (
	adfsClaimUPN       = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
	adfsClaimName      = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
	adfsClaimEmail     = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	adfsClaimGivenName = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"
	adfsClaimSurname   = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"
	adfsClaimGroup     = "http://schemas.xmlsoap.org/claims/Group"
	adfsClaimRole      = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
)

// adfsSAMLAttrs are AD FS's claim types, next to IdPify's attributes.
func adfsSAMLAttrs(s *Server, u *store.User) []saml.Attribute {
	domain := s.cfg.ADFS().Domain
	netbios, _, _ := strings.Cut(domain, ".")
	attrs := []saml.Attribute{
		{Name: adfsClaimUPN, Values: []string{u.Username + "@" + domain}},
		{Name: adfsClaimName, Values: []string{strings.ToUpper(netbios) + `\` + u.Username}},
	}
	if u.Email != "" {
		attrs = append(attrs, saml.Attribute{Name: adfsClaimEmail, Values: []string{u.Email}})
	}
	first, last := appleName(u)
	if first != "" {
		attrs = append(attrs, saml.Attribute{Name: adfsClaimGivenName, Values: []string{first}})
	}
	if last != "" {
		attrs = append(attrs, saml.Attribute{Name: adfsClaimSurname, Values: []string{last}})
	}
	if len(u.Groups) > 0 {
		attrs = append(attrs, saml.Attribute{Name: adfsClaimGroup, Values: u.Groups})
	}
	if roles := stringsOf(u.Claims["roles"]); len(roles) > 0 {
		attrs = append(attrs, saml.Attribute{Name: adfsClaimRole, Values: roles})
	}
	return attrs
}

// stringsOf is a claim value as strings: a string, or the strings of an
// array.
func stringsOf(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
