package config

import (
	"strings"
	"testing"
)

// Amazon Cognito compatibility (openspec change emulate-cognito): the
// profile's settings and its fault.

func TestCognitoProfileSetting(t *testing.T) {
	t.Parallel()
	load := func(body string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{`+body+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Cognito profile chosen
	c, err := load(`"emulate": {"profile": "cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "cognito" || c.CognitoPoolID() != "us-east-1_Example1" {
		t.Fatalf("profile %q, pool %q", c.Profile(), c.CognitoPoolID())
	}
	// A GovCloud region is accepted too, and the pool is not the chosen
	// profile's without it.
	c, err = load(`"emulate": {"profile": "none", "cognito": {"user_pool_id": "us-gov-west-1_AbC9"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != "none" || c.CognitoPoolID() != "" {
		t.Fatalf("pool without the profile: profile %q, pool %q", c.Profile(), c.CognitoPoolID())
	}

	// Spec: emulation-profiles / Missing pool ID
	for _, body := range []string{`"emulate": {"profile": "cognito"}`, `"emulate": {"profile": "cognito", "cognito": {}}`,
		`"emulate": {"profile": "cognito", "cognito": {"user_pool_id": ""}}`} {
		if _, err := load(body); err == nil || !strings.Contains(err.Error(), "emulate.cognito.user_pool_id") {
			t.Errorf("%s: error %v", body, err)
		}
	}

	// Spec: emulation-profiles / Malformed pool ID
	for _, id := range []string{"Example1", "us-east-1-Example1", "US-EAST-1_Example1", "us-east-1_Ex/ample"} {
		for _, p := range []string{"cognito", "none"} {
			_, err := load(`"emulate": {"profile": "` + p + `", "cognito": {"user_pool_id": "` + id + `"}}`)
			if err == nil || !strings.Contains(err.Error(), "emulate.cognito.user_pool_id") {
				t.Errorf("pool %q with profile %s: error %v", id, p, err)
			}
		}
	}

	// Spec: emulation-profiles / Profile name in the accepted values (Cognito)
	_, err = load(`"emulate": {"profile": "Cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}`)
	if err == nil || !strings.Contains(err.Error(), "emulate.profile") || !strings.Contains(err.Error(), "cognito") ||
		!strings.Contains(err.Error(), `"Cognito"`) {
		t.Errorf("profile Cognito: error %v", err)
	}
}

func TestCognitoFaultNeedsProfile(t *testing.T) {
	t.Parallel()
	load := func(emulate string) error {
		t.Helper()
		_, err := Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`,
		  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "fault": "cognito_wrong_token_use"}]}`))
		return err
	}
	// Spec: emulation-profiles / Profile fault without the profile (Cognito)
	for _, emulate := range []string{`{"profile": "none"}`, `{"profile": "entra", "entra": {"tenant_id": "` + lowerTenant + `"}}`} {
		err := load(emulate)
		if err == nil || !strings.Contains(err.Error(), "cognito_wrong_token_use") || !strings.Contains(err.Error(), `"cognito"`) {
			t.Errorf("%s: error %v", emulate, err)
		}
	}
	if err := load(`{"profile": "cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}`); err != nil {
		t.Errorf("fault with the profile: %v", err)
	}
}
