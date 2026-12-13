package config

import (
	"strings"
	"testing"
)

// Emulation profiles (openspec change emulation-profiles): the emulate block,
// its validation and the earlier entra.tenant_id form.

const (
	upperTenant = "6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC"
	lowerTenant = "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc"
)

func TestEmulateProfile(t *testing.T) {
	load := func(body string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{`+body+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Entra profile chosen
	// Spec: emulation-profiles / Valid tenant ID in the profile settings
	c, err := load(`"emulate": {"profile": "entra", "entra": {"tenant_id": "` + upperTenant + `"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "entra" || c.EntraTenantID() != lowerTenant || c.LegacyEntra() {
		t.Fatalf("new form: profile %q, tenant %q, legacy %v", c.Profile(), c.EntraTenantID(), c.LegacyEntra())
	}

	// No block, empty and none all mean no profile.
	for _, body := range []string{`"issuer": "http://localhost:8080"`, `"emulate": {}`, `"emulate": {"profile": ""}`, `"emulate": {"profile": "none"}`} {
		c, err := load(body)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if c.Profile() != "none" || c.EntraTenantID() != "" || c.LegacyEntra() {
			t.Fatalf("%s: profile %q, tenant %q", body, c.Profile(), c.EntraTenantID())
		}
	}

	// The earlier form resolves to the Entra profile.
	c, err = load(`"entra": {"tenant_id": "` + upperTenant + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "entra" || c.EntraTenantID() != lowerTenant || !c.LegacyEntra() {
		t.Fatalf("old form: profile %q, tenant %q, legacy %v", c.Profile(), c.EntraTenantID(), c.LegacyEntra())
	}
	// A tenant written into the old field after loading (as tests do) is
	// followed too.
	c, _ = load(`"issuer": "http://localhost:8080"`)
	c.Entra.TenantID = lowerTenant
	if c.Profile() != "entra" || c.EntraTenantID() != lowerTenant || !c.LegacyEntra() {
		t.Fatalf("field set after loading: profile %q, tenant %q", c.Profile(), c.EntraTenantID())
	}

	// Spec: emulation-profiles / Unknown profile
	for _, v := range []string{"example", "Entra"} {
		_, err := load(`"emulate": {"profile": "` + v + `", "entra": {"tenant_id": "` + lowerTenant + `"}}`)
		if err == nil || !strings.Contains(err.Error(), "emulate.profile") || !strings.Contains(err.Error(), `"`+v+`"`) ||
			!strings.Contains(err.Error(), "none") || !strings.Contains(err.Error(), "entra") ||
			!strings.Contains(err.Error(), "cognito") || !strings.Contains(err.Error(), "okta") {
			t.Errorf("profile %q: error %v", v, err)
		}
	}

	// Spec: emulation-profiles / Chosen profile without its settings
	for _, body := range []string{`"emulate": {"profile": "entra"}`, `"emulate": {"profile": "entra", "entra": {}}`, `"emulate": {"profile": "entra", "entra": {"tenant_id": ""}}`} {
		if _, err := load(body); err == nil || !strings.Contains(err.Error(), "emulate.entra.tenant_id") {
			t.Errorf("%s: error %v", body, err)
		}
	}

	// Spec: emulation-profiles / Settings of a profile that is not chosen are checked
	for _, p := range []string{"none", ""} {
		_, err := load(`"emulate": {"profile": "` + p + `", "entra": {"tenant_id": "contoso.onmicrosoft.com"}}`)
		if err == nil || !strings.Contains(err.Error(), "emulate.entra.tenant_id") {
			t.Errorf("profile %q with a bad tenant: error %v", p, err)
		}
	}

	// Spec: emulation-profiles / Unknown setting under emulate
	for _, m := range []string{"tenant_id", "example"} {
		_, err := load(`"emulate": {"profile": "none", "` + m + `": "x"}`)
		if err == nil || !strings.Contains(err.Error(), `"`+m+`"`) {
			t.Errorf("member %q: error %v", m, err)
		}
	}

	// Spec: emulation-profiles / Both forms
	for _, emulate := range []string{
		`{"profile": "entra", "entra": {"tenant_id": "` + lowerTenant + `"}}`,
		`{"profile": "entra"}`,
		`{"entra": {"tenant_id": "` + lowerTenant + `"}}`,
		`{"profile": "none"}`,
	} {
		_, err := load(`"entra": {"tenant_id": "` + lowerTenant + `"}, "emulate": ` + emulate)
		if err == nil || !strings.Contains(err.Error(), "entra.tenant_id") || !strings.Contains(err.Error(), "emulate") {
			t.Errorf("both forms %s: error %v", emulate, err)
		}
	}
}

// The profile can come from an environment variable with a default, so one
// file serves every provider a pipeline tests.
func TestEmulateProfileFromEnv(t *testing.T) {
	body := `{"emulate": {"profile": "${IDPIFY_PROFILE:-none}", "entra": {"tenant_id": "` + lowerTenant + `"}}, ` + minimalAdmin + `}`
	t.Setenv("IDPIFY_PROFILE", "entra")
	c, err := Load(writeConfig(t, body))
	if err != nil || c.Profile() != "entra" || c.EntraTenantID() != lowerTenant {
		t.Fatalf("IDPIFY_PROFILE=entra: %v %+v", err, c)
	}
	t.Setenv("IDPIFY_PROFILE", "")
	c, err = Load(writeConfig(t, body))
	if err != nil || c.Profile() != "none" || c.EntraTenantID() != "" {
		t.Fatalf("IDPIFY_PROFILE empty: %v", err)
	}
}
