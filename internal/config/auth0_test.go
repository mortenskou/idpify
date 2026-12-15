package config

import (
	"os"
	"strings"
	"testing"
)

// Auth0 compatibility (openspec change emulate-auth0): the emulate.auth0
// settings and their validation.

// auth0Clients are an API (api, exposing two scopes) and an app (web).
const auth0Clients = `"clients": [
	{"client_id": "api", "client_secret": "s", "redirect_uris": ["https://api.test/cb"], "api_scopes": ["read:messages", "write:messages"]},
	{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/callback"]}
], `

func TestAuth0Settings(t *testing.T) {
	t.Parallel()
	load := func(issuer, emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"issuer": "`+issuer+`", "emulate": `+emulate+`, `+auth0Clients+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Profile with no settings
	c, err := load("https://idp.test", `{"profile": "auth0"}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "auth0" || c.Auth0().Provider != "auth0" || c.Auth0().DefaultAudience != "" {
		t.Fatalf("defaults: profile %q, settings %+v", c.Profile(), c.Auth0())
	}

	// A full block loads, and the accessors give it under the profile only.
	full := `{"profile": "auth0", "auth0": {"provider": "google-oauth2", "default_audience": "api",
		"allowed_logout_urls": ["https://portal.test/bye"], "groups_claim": "https://example.com/roles",
		"rbac": {"api": {"add_permissions": true, "roles": {"readers": ["read:messages"]}}},
		"organization_names": true, "organizations": [{"id": "org_abc123", "name": "acme", "members": ["alice"]}]}}`
	c, err = load("https://idp.test", full)
	if err != nil {
		t.Fatal(err)
	}
	a := c.Auth0()
	if a == nil || a.Provider != "google-oauth2" || a.DefaultAudience != "api" || a.GroupsClaim != "https://example.com/roles" ||
		!a.RBAC["api"].AddPermissions || a.Org("acme") != nil || a.Org("org_abc123") == nil {
		t.Fatalf("full block: %+v", a)
	}
	if o := a.OrgByName("acme"); o == nil || o.ID != "org_abc123" {
		t.Fatalf("organization by name: %+v", o)
	}

	// Spec: emulation-profiles / Invalid settings
	for setting, block := range map[string]string{
		"emulate.auth0.provider":            `{"provider": "Auth0"}`,
		"emulate.auth0.provider ":           `{"provider": "a|b"}`,
		"emulate.auth0.default_audience":    `{"default_audience": "web"}`,
		"emulate.auth0.default_audience ":   `{"default_audience": "nothing"}`,
		"emulate.auth0.allowed_logout_urls": `{"allowed_logout_urls": ["/bye"]}`,
		"emulate.auth0.groups_claim":        `{"groups_claim": "roles"}`,
		"emulate.auth0.groups_claim ":       `{"groups_claim": "https://auth0.com/roles"}`,
		"emulate.auth0.groups_claim  ":      `{"groups_claim": "https://x.webtask.io/roles"}`,
		"emulate.auth0.rbac":                `{"rbac": {"nothing": {"roles": {}}}}`,
		"emulate.auth0.rbac ":               `{"rbac": {"api": {"roles": {"admins": ["delete:everything"]}}}}`,
		"emulate.auth0.organizations":       `{"organizations": [{"id": "abc123", "name": "acme"}]}`,
		"emulate.auth0.organizations ":      `{"organizations": [{"id": "org_abc123", "name": "Acme"}]}`,
		"emulate.auth0.organizations  ":     `{"organizations": [{"id": "org_a", "name": "acme"}, {"id": "org_a", "name": "other"}]}`,
	} {
		setting = strings.TrimSpace(setting)
		_, err := load("https://idp.test", `{"profile": "auth0", "auth0": `+block+`}`)
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: error %v", block, err)
		}
	}

	// Spec: emulation-profiles / Settings checked without the profile
	_, err = load("https://idp.test", `{"profile": "none", "auth0": {"groups_claim": "roles"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.auth0.groups_claim") {
		t.Errorf("not chosen: error %v", err)
	}
	// Without the profile the accessor says nothing.
	if c, err := load("https://idp.test", `{"profile": "none", "auth0": {"provider": "waad"}}`); err != nil || c.Auth0() != nil {
		t.Errorf("not chosen: %v, settings %+v", err, c.Auth0())
	}

	// Spec: emulation-profiles / Issuer with a path
	_, err = load("https://idp.test/tenant", `{"profile": "auth0"}`)
	if err == nil || !strings.Contains(err.Error(), "issuer") || !strings.Contains(err.Error(), "bare domain") {
		t.Errorf("issuer with a path: error %v", err)
	}
	// Without the profile a path is fine.
	if _, err := load("https://idp.test/tenant", `{"profile": "none"}`); err != nil {
		t.Errorf("issuer with a path without the profile: %v", err)
	}
}

// Spec: emulation-profiles / Profile fault without the profile (Auth0)
func TestAuth0FaultNeedsProfile(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"auth0_missing_audience", "auth0_missing_permission", "auth0_wrong_org"} {
		body := `"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "` + fault + `"}], ` + minimalAdmin + `}`
		_, err := Load(writeConfig(t, `{"emulate": {"profile": "none"}, `+body))
		if err == nil || !strings.Contains(err.Error(), fault) || !strings.Contains(err.Error(), `"auth0"`) {
			t.Errorf("%s without the profile: error %v", fault, err)
		}
		if _, err := Load(writeConfig(t, `{"emulate": {"profile": "auth0"}, `+body)); err != nil {
			t.Errorf("%s under auth0: %v", fault, err)
		}
	}
}

// The emulate block of the "Replacing Auth0" section in docs/profiles.md loads with
// the clients it names.
func TestDocsAuth0ExampleLoads(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs/profiles.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "## Replacing Auth0\n")
	if !ok {
		t.Fatal("docs/profiles.md has no Replacing Auth0 section")
	}
	_, rest, _ = strings.Cut(rest, "```json\n")
	block, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("the section has no json block")
	}
	c, err := Load(writeConfig(t, `{`+block+`, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "auth0" || c.Auth0() == nil {
		t.Fatalf("docs example loaded as %+v", c.Emulate)
	}
}

// Spec: emulation-profiles / Invalid access token profile
func TestAuth0AccessTokenProfilesConfig(t *testing.T) {
	t.Parallel()
	clients := `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"]},
		{"client_id": "api", "client_secret": "s", "redirect_uris": ["https://api.test/cb"], "api_scopes": ["read"]}]`
	c, err := Load(writeConfig(t, `{`+minimalAdmin+clients+`, "emulate": {"profile": "auth0", "auth0": {"access_token_profiles": {"api": "rfc9068"}}}}`))
	if err != nil || c.Auth0().AccessTokenProfiles["api"] != "rfc9068" {
		t.Fatalf("load: %v", err)
	}
	wantLoadErr(t, "unknown value", `{`+minimalAdmin+clients+`, "emulate": {"profile": "auth0", "auth0": {"access_token_profiles": {"api": "jwt"}}}}`, "access_token_profiles")
	wantLoadErr(t, "not an API", `{`+minimalAdmin+clients+`, "emulate": {"profile": "auth0", "auth0": {"access_token_profiles": {"web": "auth0"}}}}`, "access_token_profiles")
}
