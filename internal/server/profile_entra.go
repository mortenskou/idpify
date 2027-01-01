package server

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// The Entra ID profile: a tenant issuer, Entra-shaped endpoints for the
// tenant ID, "common" and "organizations", user realm discovery, and Entra
// claims and SAML attribute names. The tenant ID comes from
// cfg.EntraTenantID, which also covers the earlier entra.tenant_id.
var entraProfile = profile{
	accountPicker:  "Pick an account",
	signOutPicker:  true,
	signedOutTiles: true,
	// Smart lockout's page text and AADSTS50053 at the tenant token paths.
	lockedPage:  "Your account is temporarily locked to prevent unauthorized use. Try again later, and if you still have trouble, contact your admin.",
	lockedGrant: entraLockedGrant,
	name:        config.ProfileEntra,
	label:       "Entra ID",
	// Entra ignores the port of localhost and loopback redirect URIs.
	loopback: loopbackWithLocalhost,
	issuer: func(cfg *config.Config) string {
		return cfg.Issuer + "/" + cfg.EntraTenantID() + "/v2.0"
	},
	routes:    entraRoutes,
	device:    entraDevice,
	claims:    entraClaims,
	samlAttrs: entraSAMLAttrs,
	overview:  entraOverview,
	// The SCIM externalId is the oid, so an app can join a provisioned
	// user to the tokens it gets.
	externalID: func(s *Server, u *store.User) string { return objectID(s.cfg.EntraTenantID(), u.ID) },
	faults:     []option{{faultEntraGroupsOverage, "Entra: groups overage (a Graph pointer instead of the groups)"}},
	// Entra has neither RFC 8693 token exchange nor CIBA, and no DPoP.
	// Its discovery lists no grant types, and it has no introspection,
	// revocation, registration or PAR endpoints.
	grants:           []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, jwtBearerGrantType},
	unsupportedGrant: entraUnsupportedGrant,
	noDiscovery: []string{"grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint",
		"pushed_authorization_request_endpoint", "require_pushed_authorization_requests"},
	noDPoP: true,
	// Refresh tokens as Entra's (entra_refresh.go).
	refreshScope:    entraRefreshScope,
	tokenError:      entraTokenError,
	reuseRefresh:    true,
	refreshExpiry:   true,
	spaRefresh:      entraSPARefresh,
	passwordRevokes: true,
	// Entra: disabling blocks sign-in; revoking refresh tokens is a
	// separate "Revoke sessions" step.
	reenableKeepsRefresh: true,
}

// entraExternalProfile is the Entra profile for an External ID
// (external, customer) tenant, entra.external_id: no password grant (ROPC
// is not supported there), and no multi-tenant paths or user realm
// discovery (entraRoutes).
var entraExternalProfile = func() profile {
	p := entraProfile
	p.label = "Entra External ID"
	p.grants = slices.DeleteFunc(slices.Clone(entraProfile.grants), func(g string) bool { return g == "password" })
	return p
}()

// entraUnsupportedGrant is Entra's refusal of a grant it lacks: AADSTS70003
// in Entra's error body (entraError). The description's wording is
// IdPify's; apps must not depend on it.
func entraUnsupportedGrant(s *Server, w http.ResponseWriter, grant string) {
	entraError(s, w, oauthError{http.StatusBadRequest, "unsupported_grant_type", fmt.Sprintf("The app requested an unsupported grant type '%s'.", grant)}, aadstsUnsupportedGrant)
}

// entraClaims adds the Entra object and tenant IDs, and in tokens the
// version. A user's access token for an API names the scopes in scp and
// the requesting app in azp; an app-only token names the client.
func entraClaims(s *Server, c claimCtx, m map[string]any) {
	t := s.cfg.EntraTenantID()
	if c.user == nil {
		maps.Copy(m, map[string]any{"oid": objectID(t, c.client.ID), "tid": t, "ver": "2.0", "idtyp": "app"})
		return
	}
	m["oid"], m["tid"] = objectID(t, c.user.ID), t
	if c.kind == claimsUserinfo {
		return
	}
	m["ver"] = "2.0"
	if c.kind == claimsAccessToken && c.api != nil {
		m["scp"], m["azp"] = c.scope, c.client.ID
	}
	if c.kind == claimsIDToken {
		entraGroupsOverage(s, c, m)
	}
}

// Entra's group limits: above them a token or assertion carries a pointer
// to Microsoft Graph instead of the groups.
const (
	entraJWTGroupLimit   = 200 // tokens from the token endpoint
	entraFrontGroupLimit = 5   // tokens in the redirect URL (implicit, hybrid)
	entraSAMLGroupLimit  = 150
)

// entraGraphURL is the getMemberObjects URL Entra puts in its overage
// pointers: Azure AD Graph, with the tenant ID and the object ID.
func entraGraphURL(s *Server, u *store.User) string {
	t := s.cfg.EntraTenantID()
	return "https://graph.windows.net/" + t + "/users/" + objectID(t, u.ID) + "/getMemberObjects"
}

// entraGroupsOverage replaces an ID token's groups with Entra's overage
// form when the user has more groups than the limit, or the client has the
// entra_groups_overage fault: hasgroups in the redirect URL, else
// _claim_names and _claim_sources.
func entraGroupsOverage(s *Server, c claimCtx, m map[string]any) {
	g, ok := m["groups"].([]string)
	if !ok || len(g) == 0 {
		return
	}
	limit := entraJWTGroupLimit
	if c.front {
		limit = entraFrontGroupLimit
	}
	if len(g) <= limit && (c.client == nil || c.client.Fault != faultEntraGroupsOverage) {
		return
	}
	delete(m, "groups")
	if c.front {
		m["hasgroups"] = true
		return
	}
	m["_claim_names"] = map[string]any{"groups": "src1"}
	m["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": entraGraphURL(s, c.user)}}
}

// entraRoutes are the Entra-shaped aliases. The paths are literal so that
// any other tenant segment is 404. Discovery, token, keys and devicecode
// answer CORS as the root paths they stand for.
func entraRoutes(s *Server) []route {
	var rs []route
	tenants := []string{s.cfg.EntraTenantID(), "common", "organizations"}
	if s.cfg.EntraExternalID() {
		tenants = tenants[:1]
	}
	for _, tenant := range tenants {
		p := "/" + tenant
		rs = append(rs,
			route{"GET " + p + "/v2.0/.well-known/openid-configuration", s.tenantDiscovery(tenant), "/.well-known/openid-configuration"},
			route{p + "/oauth2/v2.0/authorize", s.handleAuthorize, ""},
			route{"POST " + p + "/oauth2/v2.0/token", s.handleToken, "/token"},
			route{p + "/oauth2/v2.0/logout", s.handleLogout, ""},
			route{"GET " + p + "/discovery/v2.0/keys", s.handleJWKS, "/jwks"},
		)
		if s.cfg.DeviceFlow.Enabled {
			rs = append(rs, route{"POST " + p + "/oauth2/v2.0/devicecode", s.handleDeviceAuthorization, "/device_authorization"})
		}
	}
	if s.cfg.EntraExternalID() {
		return rs
	}
	// A literal prefix rather than a {username} wildcard (profile routes
	// have none); the handler takes exactly one segment after it.
	return append(rs, route{"GET /common/userrealm/", s.handleUserRealm, ""})
}

// tenantDiscovery serves the Entra-shaped discovery document for one
// tenant segment: the tenant ID, "common" or "organizations". The latter
// two carry Entra's issuer template, which clients fill in from the
// token's tid.
func (s *Server) tenantDiscovery(tenant string) http.HandlerFunc {
	base := s.cfg.Issuer + "/" + tenant
	issuer := s.oidcIssuer
	if tenant != s.cfg.EntraTenantID() {
		issuer = s.cfg.Issuer + "/{tenantid}/v2.0"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		doc := s.discoveryDoc(issuer, base+"/oauth2/v2.0/authorize", base+"/oauth2/v2.0/token",
			base+"/oauth2/v2.0/logout", base+"/discovery/v2.0/keys", base+"/oauth2/v2.0/devicecode")
		s.providerDiscovery(doc)
		writeJSON(w, 200, doc)
	}
}

// handleUserRealm answers MSAL's user realm discovery, which it calls
// before the password grant. Every user is "Managed" (a cloud account whose
// password goes to the token endpoint), and the answer is the same for
// every username, so it does not tell which users exist.
func (s *Server) handleUserRealm(w http.ResponseWriter, r *http.Request) {
	if name := strings.TrimPrefix(r.URL.EscapedPath(), "/common/userrealm/"); name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	host := s.cfg.Issuer
	if u, err := url.Parse(host); err == nil {
		host = u.Hostname()
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"ver":                 "1.0",
		"account_type":        "Managed",
		"cloud_instance_name": host,
		"cloud_audience_urn":  "urn:federation:MicrosoftOnline",
	})
}

// faultEntraGroupsOverage gives every user with groups Entra's overage
// form of the groups claim.
const faultEntraGroupsOverage = "entra_groups_overage"

// Entra ID's claim URIs for SAML attributes.
const (
	entraObjectID    = "http://schemas.microsoft.com/identity/claims/objectidentifier"
	entraTenantID    = "http://schemas.microsoft.com/identity/claims/tenantid"
	entraName        = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
	entraEmail       = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	entraDisplayName = "http://schemas.microsoft.com/identity/claims/displayname"
	entraGroups      = "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
	entraRole        = "http://schemas.microsoft.com/ws/2008/06/identity/claims/role"
	entraGroupsLink  = "http://schemas.microsoft.com/claims/groups.link"
)

// entraSAMLAttrs returns the user's attributes under Entra's claim URIs.
// Roles come from the custom claim "roles".
func entraSAMLAttrs(s *Server, u *store.User) []saml.Attribute {
	t := s.cfg.EntraTenantID()
	attrs := []saml.Attribute{
		{Name: entraObjectID, Values: []string{objectID(t, u.ID)}},
		{Name: entraTenantID, Values: []string{t}},
		{Name: entraName, Values: []string{u.Username}},
	}
	if u.Email != "" {
		attrs = append(attrs, saml.Attribute{Name: entraEmail, Values: []string{u.Email}})
	}
	if u.Name != "" {
		attrs = append(attrs, saml.Attribute{Name: entraDisplayName, Values: []string{u.Name}})
	}
	switch {
	case len(u.Groups) > entraSAMLGroupLimit:
		attrs = append(attrs, saml.Attribute{Name: entraGroupsLink, Values: []string{entraGraphURL(s, u)}})
	case len(u.Groups) > 0:
		attrs = append(attrs, saml.Attribute{Name: entraGroups, Values: u.Groups})
	}
	var roles []string
	switch v := u.Claims["roles"].(type) {
	case string:
		roles = []string{v}
	case []any:
		for _, r := range v {
			roles = append(roles, fmt.Sprint(r))
		}
	}
	if len(roles) > 0 {
		attrs = append(attrs, saml.Attribute{Name: entraRole, Values: roles})
	}
	return attrs
}

// entraOverview lists the Entra authority and tenant discovery URL for the
// OpenID Connect card of the overview.
func entraOverview(s *Server) []option {
	iss, tenant := s.cfg.Issuer, s.cfg.EntraTenantID()
	return []option{
		{iss + "/" + tenant, "Entra authority"},
		{iss + "/" + tenant + "/v2.0/.well-known/openid-configuration", "Tenant discovery"},
		{tenant, "Tenant ID"},
	}
}
