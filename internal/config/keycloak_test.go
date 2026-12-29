package config

import (
	"slices"
	"strings"
	"testing"
)

// The Keycloak profile's settings (openspec change keycloak-profile).

func TestKeycloakSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Default realm
	c, err := load(`{"profile": "keycloak"}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "keycloak" || c.KeycloakRealm() != "master" {
		t.Fatalf("defaults: profile %q, realm %q", c.Profile(), c.KeycloakRealm())
	}

	// Spec: emulation-profiles / Named realm
	c, err = load(`{"profile": "keycloak", "keycloak": {"realm": "shop-test", "client_roles": {"orders": {"staff": ["reader", "writer"]}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.KeycloakRealm() != "shop-test" || !slices.Equal(c.KeycloakClientRoles()["orders"]["staff"], []string{"reader", "writer"}) {
		t.Fatalf("realm %q, client roles %v", c.KeycloakRealm(), c.KeycloakClientRoles())
	}
	for _, ok := range []string{"a", "my.realm_1", strings.Repeat("a", 64)} {
		if _, err := load(`{"profile": "keycloak", "keycloak": {"realm": "` + ok + `"}}`); err != nil {
			t.Errorf("realm %q: %v", ok, err)
		}
	}

	// Spec: emulation-profiles / Invalid realm name
	for _, bad := range []string{"my realm", "a/b", "..", ".", "{realm}", "a%2Fb", strings.Repeat("a", 65)} {
		_, err := load(`{"profile": "keycloak", "keycloak": {"realm": "` + bad + `"}}`)
		if err == nil || !strings.Contains(err.Error(), "emulate.keycloak.realm") {
			t.Errorf("realm %q: error %v", bad, err)
		}
	}

	// Spec: emulation-profiles / Invalid client roles
	for _, bad := range []string{`{"web": {"staff": [""]}}`, `{"": {"staff": ["r"]}}`, `{"web": {"": ["r"]}}`, `{"web": {"staff": ["a b"]}}`} {
		_, err := load(`{"profile": "keycloak", "keycloak": {"client_roles": ` + bad + `}}`)
		if err == nil || !strings.Contains(err.Error(), "emulate.keycloak.client_roles") {
			t.Errorf("client roles %s: error %v", bad, err)
		}
	}

	// Spec: emulation-profiles / Keycloak settings checked when not chosen
	_, err = load(`{"profile": "none", "keycloak": {"realm": "a/b"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.keycloak.realm") {
		t.Errorf("not chosen: error %v", err)
	}
	// Without the profile the accessors say nothing.
	c, err = load(`{"profile": "none", "keycloak": {"realm": "shop", "client_roles": {"web": {"g": ["r"]}}}}`)
	if err != nil || c.KeycloakRealm() != "" || c.KeycloakClientRoles() != nil {
		t.Errorf("not chosen: %v, realm %q, roles %v", err, c.KeycloakRealm(), c.KeycloakClientRoles())
	}

	// Spec: emulation-profiles / Unknown profile
	_, err = load(`{"profile": "Keycloak"}`)
	if err == nil || !strings.Contains(err.Error(), "keycloak") {
		t.Errorf("unknown profile: error %v", err)
	}
}

// Spec: emulation-profiles / Keycloak fault without the profile
func TestKeycloakFaultNeedsProfile(t *testing.T) {
	t.Parallel()
	client := func(fault string) string {
		return `"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "` + fault + `"}]`
	}
	for _, fault := range []string{"keycloak_no_audience", "keycloak_missing_roles"} {
		_, err := Load(writeConfig(t, `{"emulate": {"profile": "none"}, `+client(fault)+`, `+minimalAdmin+`}`))
		if err == nil || !strings.Contains(err.Error(), fault) || !strings.Contains(err.Error(), `"keycloak"`) {
			t.Errorf("%s without the profile: error %v", fault, err)
		}
		if _, err := Load(writeConfig(t, `{"emulate": {"profile": "keycloak"}, `+client(fault)+`, `+minimalAdmin+`}`)); err != nil {
			t.Errorf("%s under keycloak: %v", fault, err)
		}
	}
}
