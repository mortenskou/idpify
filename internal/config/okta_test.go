package config

import (
	"os"
	"strings"
	"testing"
)

// Okta compatibility (openspec change emulate-okta): the emulate.okta
// settings and their validation.

func TestOktaSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Default settings
	c, err := load(`{"profile": "okta"}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "okta" || c.OktaAuthorizationServer() != "default" || c.OktaAudience() != "api://default" || c.Emulate.Okta.GroupsFilter != ".*" {
		t.Fatalf("defaults: profile %q, server %q, audience %q, filter %q", c.Profile(), c.OktaAuthorizationServer(), c.OktaAudience(), c.Emulate.Okta.GroupsFilter)
	}
	if f := c.OktaGroupsFilter(); f == nil || !f.MatchString("anything") {
		t.Fatalf("default groups filter %v", f)
	}

	// Spec: emulation-profiles / Custom authorization server
	c, err = load(`{"profile": "okta", "okta": {"authorization_server": "aus1a2b3c4d5e6f7g8h9"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.OktaAuthorizationServer() != "aus1a2b3c4d5e6f7g8h9" || c.OktaAudience() != "api://default" {
		t.Fatalf("custom server %q, audience %q", c.OktaAuthorizationServer(), c.OktaAudience())
	}
	// The org authorization server has no audience setting.
	c, err = load(`{"profile": "okta", "okta": {"authorization_server": "org"}}`)
	if err != nil || c.OktaAuthorizationServer() != "org" || c.OktaAudience() != "" {
		t.Fatalf("org: %v, server %q, audience %q", err, c.OktaAuthorizationServer(), c.OktaAudience())
	}
	// The groups filter matches a whole name.
	c, err = load(`{"profile": "okta", "okta": {"groups_filter": "app-.*"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"app-admins": true, "xapp-users": false, "Everyone": false} {
		if c.OktaGroupsFilter().MatchString(name) != want {
			t.Errorf("filter app-.* on %q: want %v", name, want)
		}
	}

	// Spec: emulation-profiles / Invalid authorization server ID
	for _, id := range []string{"my server", "a/b", "default/v1", "{id}", strings.Repeat("a", 65)} {
		_, err := load(`{"profile": "okta", "okta": {"authorization_server": "` + id + `"}}`)
		if err == nil || !strings.Contains(err.Error(), "emulate.okta.authorization_server") {
			t.Errorf("authorization server %q: error %v", id, err)
		}
	}

	// Spec: emulation-profiles / Audience with the org authorization server
	_, err = load(`{"profile": "okta", "okta": {"authorization_server": "org", "audience": "api://default"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.okta.audience") || !strings.Contains(err.Error(), "org") {
		t.Errorf("audience with org: error %v", err)
	}

	// Spec: emulation-profiles / Invalid groups filter
	_, err = load(`{"profile": "okta", "okta": {"groups_filter": "("}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.okta.groups_filter") {
		t.Errorf("groups filter (: error %v", err)
	}

	// Spec: emulation-profiles / Okta settings checked when not chosen
	_, err = load(`{"profile": "none", "okta": {"authorization_server": "a/b"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.okta.authorization_server") {
		t.Errorf("not chosen: error %v", err)
	}
	// Without the profile the accessors say nothing.
	c, err = load(`{"profile": "none", "okta": {"authorization_server": "aus1"}}`)
	if err != nil || c.OktaAuthorizationServer() != "" || c.OktaAudience() != "" {
		t.Errorf("not chosen: %v, server %q, audience %q", err, c.OktaAuthorizationServer(), c.OktaAudience())
	}
}

// Spec: emulation-profiles / Okta fault without the Okta profile
func TestOktaFaultNeedsProfile(t *testing.T) {
	t.Parallel()
	for _, emulate := range []string{`{"profile": "none"}`, `{"profile": "entra", "entra": {"tenant_id": "` + lowerTenant + `"}}`} {
		for _, fault := range []string{"okta_scp_string", "okta_missing_groups"} {
			_, err := Load(writeConfig(t, `{"emulate": `+emulate+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "`+fault+`"}], `+minimalAdmin+`}`))
			if err == nil || !strings.Contains(err.Error(), fault) || !strings.Contains(err.Error(), `"okta"`) {
				t.Errorf("%s under %s: error %v", fault, emulate, err)
			}
		}
	}
	for _, fault := range []string{"okta_scp_string", "okta_missing_groups"} {
		if _, err := Load(writeConfig(t, `{"emulate": {"profile": "okta"}, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "`+fault+`"}], `+minimalAdmin+`}`)); err != nil {
			t.Errorf("%s under okta: %v", fault, err)
		}
	}
}

// The emulate block of the "Replacing Okta" section in docs/profiles.md loads.
func TestDocsOktaExampleLoads(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile("../../docs/profiles.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "## Replacing Okta\n")
	if !ok {
		t.Fatal("docs/profiles.md has no Replacing Okta section")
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
	if c.Profile() != "okta" || c.OktaAuthorizationServer() != "default" || c.OktaAudience() != "api://default" || c.Emulate.Okta.GroupsFilter != ".*" {
		t.Fatalf("docs example loaded as %+v", c.Emulate)
	}
}
