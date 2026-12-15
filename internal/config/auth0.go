package config

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// ProfileAuth0 is the Auth0 profile's emulate.profile value.
const ProfileAuth0 = "auth0"

// The access token profiles of an Auth0 API (access_token_profiles):
// Auth0's own, the default, and RFC 9068's.
const (
	Auth0TokenProfile   = "auth0"
	RFC9068TokenProfile = "rfc9068"
)

// RFC9068 reports whether the API's access tokens follow RFC 9068's
// profile.
func (a *Auth0Settings) RFC9068(api string) bool {
	return a != nil && a.AccessTokenProfiles[api] == RFC9068TokenProfile
}

// Auth0Settings are the Auth0 profile's settings, all optional: the sub
// prefix (the identity provider ID), the tenant's default API, its
// allowed logout URLs, a namespaced claim for the user's groups, role-based
// permissions per API, and organizations.
type Auth0Settings struct {
	Provider          string               `json:"provider"`
	DefaultAudience   string               `json:"default_audience"`
	AllowedLogoutURLs []string             `json:"allowed_logout_urls"`
	GroupsClaim       string               `json:"groups_claim"`
	RBAC              map[string]Auth0RBAC `json:"rbac"`
	OrganizationNames bool                 `json:"organization_names"`
	Organizations     []Auth0Org           `json:"organizations"`
	// AccessTokenProfiles maps an API to its access token profile: auth0
	// (the default) or rfc9068.
	AccessTokenProfiles map[string]string `json:"access_token_profiles"`
}

// Auth0RBAC is one API's role-based access control: the permissions (API
// scopes) each group grants, as an Auth0 role does, and whether tokens list
// them in a permissions claim.
type Auth0RBAC struct {
	AddPermissions bool                `json:"add_permissions"`
	Roles          map[string][]string `json:"roles"`
}

// Auth0Org is an organization: its ID, its name and its members
// (usernames).
type Auth0Org struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

var (
	// auth0ProviderPattern is an identity provider ID, the part of an
	// Auth0 user ID before the bar (auth0, google-oauth2, samlp, waad).
	auth0ProviderPattern = regexp.MustCompile(`^[a-z0-9-]+$`)
	auth0OrgIDPattern    = regexp.MustCompile(`^org_[A-Za-z0-9]+$`)
	auth0OrgNamePattern  = regexp.MustCompile(`^[a-z0-9_-]+$`)
	// auth0ReservedHosts cannot be a custom claim's namespace
	// (https://auth0.com/docs/secure/tokens/json-web-tokens/create-custom-claims).
	auth0ReservedHosts = []string{"auth0.com", "webtask.io", "webtask.run"}
)

// checkAuth0 validates the Auth0 settings against the configured clients
// and fills in the default provider; it runs whether or not the profile is
// chosen. With the profile chosen, the issuer must have no path.
func (c *Config) checkAuth0() error {
	a := &c.Emulate.Auth0
	if a.Provider == "" {
		a.Provider = "auth0"
	}
	if !auth0ProviderPattern.MatchString(a.Provider) {
		return fmt.Errorf("emulate.auth0.provider %q must be lower-case letters, digits and dashes, such as auth0 or google-oauth2", a.Provider)
	}
	api := func(id string) *ClientSeed {
		for i := range c.Clients {
			if c.Clients[i].ClientID == id && len(c.Clients[i].APIScopes) > 0 {
				return &c.Clients[i]
			}
		}
		return nil
	}
	if d := a.DefaultAudience; d != "" && api(d) == nil {
		return fmt.Errorf("emulate.auth0.default_audience %q must be the client_id of a client in the file with api_scopes", d)
	}
	for _, u := range a.AllowedLogoutURLs {
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" || p.Fragment != "" || strings.Contains(u, "#") {
			return fmt.Errorf("emulate.auth0.allowed_logout_urls: %q must be an absolute http or https URL without a fragment", u)
		}
	}
	if g := a.GroupsClaim; g != "" {
		p, err := url.Parse(g)
		if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
			return fmt.Errorf("emulate.auth0.groups_claim %q must be a namespaced claim name: an http or https URL such as https://example.com/roles", g)
		}
		h := strings.ToLower(p.Hostname())
		for _, r := range auth0ReservedHosts {
			if h == r || strings.HasSuffix(h, "."+r) {
				return fmt.Errorf("emulate.auth0.groups_claim %q cannot use the namespace %s, which Auth0 reserves; use a domain of your own", g, r)
			}
		}
	}
	for id, p := range a.AccessTokenProfiles {
		if api(id) == nil {
			return fmt.Errorf("emulate.auth0.access_token_profiles: %q must be the client_id of a client in the file with api_scopes", id)
		}
		if p != Auth0TokenProfile && p != RFC9068TokenProfile {
			return fmt.Errorf("emulate.auth0.access_token_profiles: API %q has %q; use %q (Auth0's default, typ JWT) or %q (typ at+jwt)", id, p, Auth0TokenProfile, RFC9068TokenProfile)
		}
	}
	for id, rb := range a.RBAC {
		cl := api(id)
		if cl == nil {
			return fmt.Errorf("emulate.auth0.rbac: %q must be the client_id of a client in the file with api_scopes", id)
		}
		for group, perms := range rb.Roles {
			for _, p := range perms {
				if !slices.Contains(cl.APIScopes, p) {
					return fmt.Errorf("emulate.auth0.rbac: group %q of API %q grants %q, which is not one of its api_scopes: %s", group, id, p, strings.Join(cl.APIScopes, ", "))
				}
			}
		}
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, o := range a.Organizations {
		switch {
		case !auth0OrgIDPattern.MatchString(o.ID):
			return fmt.Errorf("emulate.auth0.organizations: id %q must start with org_ followed by letters and digits, such as org_9ybsU1dN2dKfDkBi", o.ID)
		case !auth0OrgNamePattern.MatchString(o.Name):
			return fmt.Errorf("emulate.auth0.organizations: name %q must be lower-case letters, digits, _ and -", o.Name)
		case ids[o.ID]:
			return fmt.Errorf("emulate.auth0.organizations: id %q is used twice", o.ID)
		case names[o.Name]:
			return fmt.Errorf("emulate.auth0.organizations: name %q is used twice", o.Name)
		}
		ids[o.ID], names[o.Name] = true, true
	}
	if c.Emulate.Profile == ProfileAuth0 {
		if u, err := url.Parse(c.Issuer); err == nil && u.Path != "" {
			return fmt.Errorf(`issuer %q has a path, which emulate.profile "auth0" does not allow: Auth0 SDKs take a bare domain and build https://{domain}/ from it; use an issuer such as %s://%s`, c.Issuer, u.Scheme, u.Host)
		}
	}
	return nil
}

// Auth0 is the Auth0 profile's settings, or nil when the Auth0 profile is
// not chosen.
func (c *Config) Auth0() *Auth0Settings {
	if c.Profile() != ProfileAuth0 {
		return nil
	}
	return &c.Emulate.Auth0
}

// Org is the organization with this ID, or nil.
func (a *Auth0Settings) Org(id string) *Auth0Org {
	for i := range a.Organizations {
		if a.Organizations[i].ID == id {
			return &a.Organizations[i]
		}
	}
	return nil
}

// OrgByName is the organization with this name, or nil.
func (a *Auth0Settings) OrgByName(name string) *Auth0Org {
	for i := range a.Organizations {
		if a.Organizations[i].Name == name {
			return &a.Organizations[i]
		}
	}
	return nil
}
