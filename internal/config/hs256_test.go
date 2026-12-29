package config

import (
	"slices"
	"strings"
	"testing"
)

// A 40-character client secret, long enough for HS256.
const longSecret = "0123456789abcdef0123456789abcdef01234567"

// hs256Client is a configuration with HS256 enabled (algs) and one client
// with the given members, under the given emulate block ("" for none).
func hs256Client(emulate, algs, members string) string {
	e := ""
	if emulate != "" {
		e = `"emulate": ` + emulate + `, `
	}
	return `{` + e + `"signing": {"algorithms": ` + algs + `}, ` + minimalAdmin +
		`, "clients": [{"client_id": "web", "redirect_uris": ["http://a.test/cb"], ` + members + `}]}`
}

// Spec: signing-keys / HS256 enabled publishes no key
// (the configuration's half: HS256 loads and names no key; the JWKS is
// checked in internal/server)
func TestSigningAlgorithmsHS256(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "signing": {"algorithms": ["RS256", "HS256"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.SigningAlgorithms(), ","); got != "RS256" {
		t.Errorf("SigningAlgorithms (keys) %s, want RS256 only", got)
	}
	if !c.AlgorithmEnabled("HS256") {
		t.Error("HS256 not enabled")
	}
	if got := strings.Join(c.IDTokenAlgorithms(), ","); got != "RS256,HS256" {
		t.Errorf("IDTokenAlgorithms %s", got)
	}
	if got := strings.Join(c.ClientAlgorithms(), ","); got != "RS256" {
		t.Errorf("ClientAlgorithms (access tokens) %s", got)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.AlgorithmEnabled("HS256") || slices.Contains(c.IDTokenAlgorithms(), "HS256") {
		t.Error("HS256 enabled by default")
	}
}

// Spec: signing-keys / Unknown algorithm
func TestSigningAlgorithmsUnknownHS512(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "HS512", `{`+minimalAdmin+`, "signing": {"algorithms": ["RS256","HS512"]}}`, "signing.algorithms", "RS256", "PS256", "ES256", "HS256")
}

// Spec: signing-keys / HS256 in signing.keys
func TestSigningKeysHS256(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "HS256 key", `{`+minimalAdmin+`, "signing": {"algorithms": ["HS256"], "keys": {"HS256": "k.pem"}}}`, "signing.keys", "HS256", "client's secret")
}

// Spec: signing-keys / Public client
func TestHS256PublicClient(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "public", hs256Client("", `["HS256"]`, `"public": true, "id_token_signed_response_alg": "HS256"`),
		`"web"`, "HS256", "client secret")
	wantLoadErr(t, "private_key_jwt", hs256Client("", `["HS256"]`,
		`"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://a.test/jwks", "id_token_signed_response_alg": "HS256"`),
		`"web"`, "HS256", "client secret")
}

// Spec: signing-keys / Short secret in the configuration
func TestHS256ShortSecret(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "short", hs256Client("", `["HS256"]`, `"client_secret": "01234567890123456789", "id_token_signed_response_alg": "HS256"`),
		`"web"`, "HS256", "32")
	c, err := Load(writeConfig(t, hs256Client("", `["HS256"]`, `"client_secret": "`+longSecret+`", "id_token_signed_response_alg": "HS256"`)))
	if err != nil || c.Clients[0].IDTokenAlg != "HS256" {
		t.Fatalf("long secret: %v", err)
	}
}

// Spec: signing-keys / HS256 not enabled
// (the configuration; registration and the form are tested in internal/server)
func TestHS256NotEnabled(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "not enabled", hs256Client("", `["RS256"]`, `"client_secret": "`+longSecret+`", "id_token_signed_response_alg": "HS256"`),
		`"web"`, "id_token_signed_response_alg", "HS256", "signing.algorithms")
}

// Spec: signing-keys / Access token algorithm
// (the configuration; the form and the test API are tested in internal/server)
func TestHS256AccessToken(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "access token", hs256Client("", `["HS256"]`, `"client_secret": "`+longSecret+`", "access_token_signed_response_alg": "HS256"`),
		`"web"`, "access_token_signed_response_alg", "access tokens cannot be HS256")
}

// Spec: signing-keys / Profile without HS256
// (the configuration; the form is tested in internal/server)
func TestHS256Profiles(t *testing.T) {
	t.Parallel()
	member := `"client_secret": "` + longSecret + `", "id_token_signed_response_alg": "HS256"`
	for name, emulate := range map[string]string{
		"Entra":    `{"profile": "entra", "entra": {"tenant_id": "11111111-2222-3333-4444-555555555555"}}`,
		"Cognito":  `{"profile": "cognito", "cognito": {"user_pool_id": "us-east-1_Example1"}}`,
		"Okta":     `{"profile": "okta"}`,
		"Google":   `{"profile": "google"}`,
		"Firebase": `{"profile": "firebase", "firebase": {"project_id": "demo-idpify"}}`,
	} {
		wantLoadErr(t, name, hs256Client(emulate, `["HS256"]`, member), `"web"`, name, "HS256")
	}
	c, err := Load(writeConfig(t, hs256Client(`{"profile": "auth0"}`, `["HS256"]`, member)))
	if err != nil {
		t.Fatalf("auth0: %v", err)
	}
	if !slices.Contains(c.IDTokenAlgorithms(), "HS256") {
		t.Errorf("auth0 IDTokenAlgorithms %v", c.IDTokenAlgorithms())
	}
	c, err = Load(writeConfig(t, hs256Client(`{"profile": "okta"}`, `["HS256"]`, `"client_secret": "s"`)))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(c.IDTokenAlgorithms(), "HS256") {
		t.Errorf("okta IDTokenAlgorithms %v", c.IDTokenAlgorithms())
	}
}

// Spec: signing-keys / Fault without a secret
// (the configuration; the form and the test API are tested in internal/server)
func TestHS256SecretFaultNeedsSecret(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "public", hs256Client("", `["RS256"]`, `"public": true, "fault": "alg_hs256_secret"`),
		`"web"`, "alg_hs256_secret", "client secret")
	wantLoadErr(t, "private_key_jwt", hs256Client("", `["RS256"]`,
		`"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://a.test/jwks", "fault": "alg_hs256_secret"`),
		`"web"`, "alg_hs256_secret", "client secret")
	if _, err := Load(writeConfig(t, hs256Client("", `["RS256"]`, `"client_secret": "s", "fault": "alg_hs256_secret"`))); err != nil {
		t.Errorf("confidential: %v", err)
	}
}

// Spec: signing-keys / Fault on an HS256 client
func TestHS256SecretFaultOnHS256Client(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "HS256 client", hs256Client("", `["HS256"]`, `"client_secret": "`+longSecret+`", "id_token_signed_response_alg": "HS256", "fault": "alg_hs256_secret"`),
		`"web"`, "already HS256", "wrong_alg", "alg_hs256")
}
