package config

import (
	"slices"
	"strings"
	"testing"
)

// Azure AD B2C (openspec change b2c-profile): the emulate.b2c settings and
// their validation.

const b2cTenantID = "8a7f1c2e-4a0b-4d9c-8e3a-1234567890ab"

func TestB2CSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / B2C profile chosen
	c, err := load(`{"profile": "b2c", "b2c": {"tenant": "contosob2c", "tenant_id": "` + strings.ToUpper(b2cTenantID) + `"}}`)
	if err != nil {
		t.Fatal(err)
	}
	b := c.B2C()
	if c.Profile() != ProfileB2C || b == nil || b.Tenant != "contosob2c" || b.TenantID != b2cTenantID ||
		!slices.Equal(b.Policies, []string{"B2C_1_signupsignin1"}) || b.PolicyClaim != "tfp" {
		t.Fatalf("b2c: profile %q, settings %+v", c.Profile(), b)
	}
	c, err = load(`{"profile": "b2c", "b2c": {"tenant": "contosob2c", "tenant_id": "` + b2cTenantID + `", "policies": ["B2C_1_signin", "B2C_1A_custom"], "policy_claim": "acr"}}`)
	if err != nil || !slices.Equal(c.B2C().Policies, []string{"B2C_1_signin", "B2C_1A_custom"}) || c.B2C().PolicyClaim != "acr" {
		t.Fatalf("b2c with settings: %v %+v", err, c.B2C())
	}
	if c, err := load(`{"profile": "none", "b2c": {"tenant": "contosob2c"}}`); err != nil || c.B2C() != nil {
		t.Fatalf("b2c settings without the profile: %v", err)
	}

	// Spec: emulation-profiles / Invalid B2C settings
	id := `"tenant_id": "` + b2cTenantID + `"`
	for body, want := range map[string]string{
		`{"tenant": "contosob2c"}`:                                                 "emulate.b2c.tenant_id",
		`{` + id + `}`:                                                             "emulate.b2c.tenant",
		`{"tenant": "Contoso", ` + id + `}`:                                        "emulate.b2c.tenant",
		`{"tenant": "contosob2c", "tenant_id": "not-a-guid"}`:                      "emulate.b2c.tenant_id",
		`{"tenant": "contosob2c", ` + id + `, "policies": ["signin"]}`:             "emulate.b2c.policies",
		`{"tenant": "contosob2c", ` + id + `, "policies": ["B2C_1_a b"]}`:          "emulate.b2c.policies",
		`{"tenant": "contosob2c", ` + id + `, "policies": ["B2C_1_a", "b2c_1_A"]}`: "emulate.b2c.policies",
		`{"tenant": "contosob2c", ` + id + `, "policy_claim": "sub"}`:              "emulate.b2c.policy_claim",
	} {
		_, err := load(`{"profile": "b2c", "b2c": ` + body + `}`)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v", body, err)
		}
	}
}

// Spec: emulation-profiles / B2C fault under another profile
func TestB2CFaultOtherProfile(t *testing.T) {
	t.Parallel()
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "fault": "b2c_wrong_policy"}]}`))
	if err == nil || !strings.Contains(err.Error(), `fault "b2c_wrong_policy" needs emulate.profile "b2c"`) {
		t.Fatalf("error %v", err)
	}
}

func TestEntraExternalIDSetting(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{"emulate": {"profile": "entra", "entra": {"tenant_id": "`+b2cTenantID+`", "external_id": true}}, `+minimalAdmin+`}`))
	if err != nil || !c.EntraExternalID() {
		t.Fatalf("external_id: %v", err)
	}
	c, err = Load(writeConfig(t, `{"emulate": {"profile": "none", "entra": {"external_id": true}}, `+minimalAdmin+`}`))
	if err != nil || c.EntraExternalID() {
		t.Fatalf("external_id without the profile: %v", err)
	}
}
