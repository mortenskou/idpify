package config

import (
	"strings"
	"testing"
)

// Sign in with Apple (openspec change apple-profile): the emulate.apple
// settings and their validation.

func TestAppleSettings(t *testing.T) {
	t.Parallel()
	load := func(emulate string) (*Config, error) {
		t.Helper()
		return Load(writeConfig(t, `{"emulate": `+emulate+`, `+minimalAdmin+`}`))
	}

	// Spec: emulation-profiles / Apple profile chosen
	c, err := load(`{"profile": "apple", "apple": {"team_id": "TEAM123456"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile() != ProfileApple || c.Apple() == nil || c.Apple().TeamID != "TEAM123456" || c.Apple().Issuer != IssuerProvider || c.Apple().RealUserStatus != nil {
		t.Fatalf("apple: profile %q, settings %+v", c.Profile(), c.Apple())
	}
	c, err = load(`{"profile": "apple", "apple": {"team_id": "TEAM123456", "issuer": "local", "real_user_status": 2}}`)
	if err != nil || c.Apple().Issuer != IssuerLocal || c.Apple().RealUserStatus == nil || *c.Apple().RealUserStatus != 2 {
		t.Fatalf("apple with settings: %v %+v", err, c.Apple())
	}
	if c, err := load(`{"profile": "none", "apple": {"team_id": "TEAM123456"}}`); err != nil || c.Apple() != nil {
		t.Fatalf("apple settings without the profile: %v", err)
	}

	// Spec: emulation-profiles / Invalid Apple settings
	for body, want := range map[string]string{
		`{}`:                        "emulate.apple.team_id",
		`{"team_id": "team123456"}`: "emulate.apple.team_id",
		`{"team_id": "TEAM12"}`:     "emulate.apple.team_id",
		`{"team_id": "TEAM123456", "issuer": "apple"}`:      "emulate.apple.issuer",
		`{"team_id": "TEAM123456", "real_user_status": 3}`:  "emulate.apple.real_user_status",
		`{"team_id": "TEAM123456", "real_user_status": -1}`: "emulate.apple.real_user_status",
	} {
		_, err := load(`{"profile": "apple", "apple": ` + body + `}`)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v", body, err)
		}
	}
}

// Spec: emulation-profiles / Config file client with ES256 under Apple
func TestAppleClientsRS256(t *testing.T) {
	t.Parallel()
	_, err := Load(writeConfig(t, `{"emulate": {"profile": "apple", "apple": {"team_id": "TEAM123456"}}, "signing": {"algorithms": ["ES256"]}, `+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "id_token_signed_response_alg": "ES256"}]}`))
	if err == nil || !strings.Contains(err.Error(), "web") || !strings.Contains(err.Error(), "id_token_signed_response_alg") || !strings.Contains(err.Error(), "Apple") {
		t.Fatalf("error %v", err)
	}
}

// Spec: emulation-profiles / Apple fault under another profile
func TestAppleFaultOtherProfile(t *testing.T) {
	t.Parallel()
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`,
	  "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app.test/cb"], "fault": "apple_no_user"}]}`))
	if err == nil || !strings.Contains(err.Error(), `fault "apple_no_user" needs emulate.profile "apple"`) {
		t.Fatalf("error %v", err)
	}
}
