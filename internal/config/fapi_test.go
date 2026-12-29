package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// FAPI 2.0 client settings (openspec change fapi2-mode).

// fapiConfig is a configuration with an https issuer, PS256 and ES256
// enabled, and one client "bank" whose members are the FAPI ones that fit,
// changed by extra (members to replace or add; nil removes one).
func fapiConfig(t *testing.T, issuer string, extra map[string]any) string {
	t.Helper()
	r := testRSAJWK(t, 2048, "r1")
	members := map[string]any{
		"client_id": "bank", "fapi": "2.0", "redirect_uris": []string{"https://bank.test/cb"},
		"token_endpoint_auth_method": "private_key_jwt", "jwks": map[string]any{"keys": []any{r}},
		"id_token_signed_response_alg": "PS256", "access_token_signed_response_alg": "PS256",
	}
	for k, v := range extra {
		if v == nil {
			delete(members, k)
			continue
		}
		members[k] = v
	}
	return `{` + minimalAdmin + `, "issuer": "` + issuer + `", "signing": {"algorithms": ["RS256", "PS256", "ES256"]}, "clients": [` + jsonOf(t, members) + `]}`
}

// Spec: oauth-clients / FAPI client that fits
func TestFAPIClientFits(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"2.0", "2.0-message-signing"} {
		extra := map[string]any{"fapi": mode, "redirect_uris": []string{"https://bank.test/cb", "http://127.0.0.1/cb", "http://[::1]:8080/cb"}}
		if mode == "2.0-message-signing" {
			extra["authorization_signed_response_alg"] = "ES256"
		}
		c, err := Load(writeConfig(t, fapiConfig(t, "https://idp.test", extra)))
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if c.Clients[0].FAPI != mode {
			t.Errorf("fapi %q, want %q", c.Clients[0].FAPI, mode)
		}
	}
}

// Spec: oauth-clients / Unknown FAPI value
func TestFAPIUnknownValue(t *testing.T) {
	t.Parallel()
	wantLoadErr(t, "fapi 1.0", fapiConfig(t, "https://idp.test", map[string]any{"fapi": "1.0"}), `"bank"`, "fapi", "2.0", "2.0-message-signing")
}

// Spec: oauth-clients / Secret authentication refused
// Spec: oauth-clients / Public client refused
// Spec: oauth-clients / Implicit switches refused
// Spec: oauth-clients / Plain http redirect URI refused
// Spec: oauth-clients / http issuer refused
// Spec: oauth-clients / Algorithm outside FAPI refused
func TestFAPISettingsRefused(t *testing.T) {
	t.Parallel()
	secret := map[string]any{"token_endpoint_auth_method": nil, "jwks": nil, "client_secret": "s3cret"}
	for name, c := range map[string]struct {
		issuer string
		extra  map[string]any
		parts  []string
	}{
		"client secret":        {"https://idp.test", secret, []string{`"bank"`, "token_endpoint_auth_method", "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"}},
		"client_secret_jwt":    {"https://idp.test", map[string]any{"token_endpoint_auth_method": "client_secret_jwt", "jwks": nil, "client_secret": strings.Repeat("s", 32)}, []string{`"bank"`, "token_endpoint_auth_method"}},
		"public":               {"https://idp.test", map[string]any{"public": true, "token_endpoint_auth_method": nil, "jwks": nil}, []string{`"bank"`, "confidential"}},
		"implicit ID token":    {"https://idp.test", map[string]any{"implicit_id_token": true}, []string{`"bank"`, "implicit_id_token", "code"}},
		"implicit token":       {"https://idp.test", map[string]any{"implicit_access_token": true}, []string{`"bank"`, "implicit_access_token"}},
		"http redirect":        {"https://idp.test", map[string]any{"redirect_uris": []string{"http://bank.test/cb"}}, []string{`"bank"`, "http://bank.test/cb", "https"}},
		"localhost redirect":   {"https://idp.test", map[string]any{"redirect_uris": []string{"http://localhost/cb"}}, []string{`"bank"`, "http://localhost/cb", "https"}},
		"custom scheme":        {"https://idp.test", map[string]any{"redirect_uris": []string{"com.bank.app:/cb"}}, []string{`"bank"`, "com.bank.app:/cb"}},
		"http issuer":          {"http://localhost:8080", nil, []string{`"bank"`, "https issuer", "tls"}},
		"no ID token alg":      {"https://idp.test", map[string]any{"id_token_signed_response_alg": nil}, []string{`"bank"`, "id_token_signed_response_alg", "PS256, ES256 or EdDSA", "signing.algorithms"}},
		"RS256 access tokens":  {"https://idp.test", map[string]any{"access_token_signed_response_alg": "RS256"}, []string{`"bank"`, "access_token_signed_response_alg", "PS256, ES256 or EdDSA"}},
		"RS256 userinfo":       {"https://idp.test", map[string]any{"userinfo_signed_response_alg": "RS256"}, []string{`"bank"`, "userinfo_signed_response_alg"}},
		"signing without JARM": {"https://idp.test", map[string]any{"fapi": "2.0-message-signing"}, []string{`"bank"`, "authorization_signed_response_alg"}},
	} {
		wantLoadErr(t, name, fapiConfig(t, c.issuer, c.extra), c.parts...)
	}
}

// Spec: oauth-clients / Plain http redirect URI refused
func TestFAPILoopbackHosts(t *testing.T) {
	t.Parallel()
	for uri, want := range map[string]bool{
		"https://bank.test/cb":     true,
		"http://127.0.0.1/cb":      true,
		"http://127.0.0.1:5000/cb": true,
		"http://[::1]/cb":          true,
		"http://[::1]:5000/cb":     true,
		"http://localhost/cb":      false,
		"http://127.0.0.2/cb":      false,
		"http://bank.test/cb":      false,
		"http://127.0.0.1.nip.io/": false,
		"com.bank.app:/cb":         false,
		"https:/cb":                false,
	} {
		if got := fapiRedirectOK(uri); got != want {
			t.Errorf("%s: %v, want %v", uri, got, want)
		}
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Spec: fault-injection / Issuer fault names checked
func TestAuthzIssFaults(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"authz_no_iss", "authz_wrong_iss"} {
		if _, err := Load(writeConfig(t, fapiConfig(t, "https://idp.test", map[string]any{"fault": f}))); err != nil {
			t.Errorf("%s on a FAPI client: %v", f, err)
		}
	}
	wantLoadErr(t, "authz_missing_iss", fapiConfig(t, "https://idp.test", map[string]any{"fault": "authz_missing_iss"}), "authz_missing_iss", "authz_no_iss", "authz_wrong_iss")
}
