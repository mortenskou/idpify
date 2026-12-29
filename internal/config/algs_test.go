package config

import (
	"strings"
	"testing"
)

func wantLoadErr(t *testing.T, what, body string, parts ...string) {
	t.Helper()
	_, err := Load(writeConfig(t, body))
	if err == nil {
		t.Errorf("%s: loaded", what)
		return
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error %q does not mention %q", what, err, p)
		}
	}
}

func TestSigningAlgorithmsLoad(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"algorithms": ["ES256", "RS256", "PS256"], "keys": {"ES256": "ec.pem"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SigningAlgorithms(), ","); got != "RS256,PS256,ES256" {
		t.Errorf("enabled %s", got)
	}
	if c.Signing.Keys["ES256"] != "ec.pem" {
		t.Errorf("keys %v", c.Signing.Keys)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SigningAlgorithms(), ","); got != "RS256" {
		t.Errorf("default enabled %s", got)
	}
	if !c.AlgorithmEnabled("RS256") || !c.AlgorithmEnabled("") || c.AlgorithmEnabled("ES256") {
		t.Error("AlgorithmEnabled")
	}
}

// Spec: signing-keys / Unknown algorithm
func TestSigningAlgorithmsUnknown(t *testing.T) {
	for _, list := range []string{`["RS256","HS512"]`, `["ES512"]`, `["Ed25519"]`, `["PS384"]`, `["none"]`, `["es256"]`, `["eddsa"]`} {
		wantLoadErr(t, list, `{`+minimalAdmin+`, "signing": {"algorithms": `+list+`}}`, "signing.algorithms",
			"RS256", "PS256", "ES256", "RS384", "RS512", "ES384", "EdDSA", "HS256")
	}
}

// The configuration's half of signing-keys "Added algorithms enabled".
func TestSigningAlgorithmsAdded(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"algorithms": ["EdDSA", "ES384", "RS512", "RS384", "HS256"], "keys": {"ES384": "p384.pem", "EdDSA": "ed.pem"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SigningAlgorithms(), ","); got != "RS256,RS384,RS512,ES384,EdDSA" {
		t.Errorf("enabled %s", got)
	}
	if got := strings.Join(c.ClientAlgorithms(), ","); got != "RS256,RS384,RS512,ES384,EdDSA" {
		t.Errorf("client algorithms %s", got)
	}
	// A key for an added algorithm that is not enabled, or one that is not
	// supported, is refused with the accepted names.
	wantLoadErr(t, "ES384 not enabled", `{`+minimalAdmin+`, "signing": {"keys": {"ES384": "p384.pem"}}}`, "signing.keys", "ES384", "signing.algorithms")
	wantLoadErr(t, "ES512 key", `{`+minimalAdmin+`, "signing": {"algorithms": ["ES384"], "keys": {"ES512": "p521.pem"}}}`,
		"signing.keys", "ES512", "PS256", "ES256", "RS384", "RS512", "ES384", "EdDSA")
}

// Spec: signing-keys / Configured key of the wrong type
// (the configuration's half: a key for an algorithm that is not enabled,
// and RS256, which is configured with signing.key; the key files are
// checked at startup, in internal/server)
func TestSigningKeysConfig(t *testing.T) {
	wantLoadErr(t, "not enabled", `{`+minimalAdmin+`, "signing": {"keys": {"ES256": "ec.pem"}}}`, "signing.keys", "ES256", "ec.pem", "signing.algorithms")
	wantLoadErr(t, "PS256 not enabled", `{`+minimalAdmin+`, "signing": {"algorithms": ["ES256"], "keys": {"PS256": "pss.pem"}}}`, "signing.keys", "PS256", "pss.pem")
	wantLoadErr(t, "RS256", `{`+minimalAdmin+`, "signing": {"keys": {"RS256": "rsa.pem"}}}`, "signing.keys", "RS256", "rsa.pem", "signing.key")
	wantLoadErr(t, "unknown", `{`+minimalAdmin+`, "signing": {"algorithms": ["ES256"], "keys": {"ES384": "ec.pem"}}}`, "signing.keys", "ES384")
	wantLoadErr(t, "empty path", `{`+minimalAdmin+`, "signing": {"algorithms": ["ES256"], "keys": {"ES256": ""}}}`, "signing.keys", "ES256")
}

// Spec: signing-keys / Algorithm not enabled
// (the configuration; the admin form is tested in internal/server)
func TestClientAlgorithmNotEnabled(t *testing.T) {
	client := func(member, alg string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "` + member + `": "` + alg + `"}]`
	}
	wantLoadErr(t, "ID token ES256", client("id_token_signed_response_alg", "ES256")+`}`, `"web"`, "id_token_signed_response_alg", "ES256", "RS256")
	wantLoadErr(t, "access token PS256", client("access_token_signed_response_alg", "PS256")+`}`, `"web"`, "access_token_signed_response_alg", "PS256")
	wantLoadErr(t, "none", client("id_token_signed_response_alg", "none")+`, "signing": {"algorithms": ["ES256"]}}`, `"web"`, "RS256, ES256")
	c, err := Load(writeConfig(t, client("id_token_signed_response_alg", "ES256")+`, "signing": {"algorithms": ["ES256"]}}`))
	if err != nil || c.Clients[0].IDTokenAlg != "ES256" {
		t.Fatalf("enabled: %v", err)
	}
	if _, err := Load(writeConfig(t, client("access_token_signed_response_alg", "RS256")+`}`)); err != nil {
		t.Fatalf("RS256: %v", err)
	}
}

// Spec: signing-keys / Unknown algorithm fault name
func TestAlgorithmFaultNames(t *testing.T) {
	client := func(fault string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "fault": "` + fault + `"}]}`
	}
	wantLoadErr(t, "alg_hs512", client("alg_hs512"), `"web"`, "fault", "alg_hs512", "alg_none", "alg_hs256", "wrong_alg")
	for _, f := range []string{"alg_none", "alg_hs256", "wrong_alg"} {
		if _, err := Load(writeConfig(t, client(f))); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A web client with one algorithm setting, under an emulation profile.
func profileClientAlg(emulate, member, alg, algs string) string {
	return `{"emulate": ` + emulate + `, "signing": {"algorithms": ` + algs + `}, ` + minimalAdmin +
		`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "` + member + `": "` + alg + `"}]}`
}

// Spec: emulation-profiles / Config file client with PS256 under Google
func TestGoogleClientAlgorithmRS256Only(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "google PS256", profileClientAlg(`{"profile": "google"}`, "id_token_signed_response_alg", "PS256", `["PS256"]`),
		`"web"`, "id_token_signed_response_alg", "google", "RS256")
	if _, err := Load(writeConfig(t, profileClientAlg(`{"profile": "google"}`, "id_token_signed_response_alg", "RS256", `["PS256"]`))); err != nil {
		t.Errorf("google RS256: %v", err)
	}
}

// Spec: emulation-profiles / Config file client with ES256 under Firebase
func TestFirebaseClientAlgorithmRS256Only(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "firebase ES256", profileClientAlg(`{"profile": "firebase", "firebase": {"project_id": "demo-idpify"}}`, "access_token_signed_response_alg", "ES256", `["ES256"]`),
		`"web"`, "access_token_signed_response_alg", "firebase", "RS256")
}

// Spec: emulation-profiles / Other profiles keep the algorithms
// (loading; the token's alg is checked in internal/server)
func TestEntraClientAlgorithmKept(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, profileClientAlg(`{"profile": "entra", "entra": {"tenant_id": "11111111-2222-3333-4444-555555555555"}}`, "id_token_signed_response_alg", "PS256", `["PS256"]`)))
	if err != nil || c.Clients[0].IDTokenAlg != "PS256" {
		t.Fatalf("entra PS256: %v", err)
	}
	if got := c.ClientAlgorithms(); len(got) != 2 {
		t.Errorf("ClientAlgorithms %v", got)
	}
}
