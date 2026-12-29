package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

var b64 = base64.RawURLEncoding

func testRSAJWK(t *testing.T, bits int, kid string) map[string]any {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "RSA", "kid": kid, "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
}

func testECJWK(t *testing.T, curve elliptic.Curve, crv, kid string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (curve.Params().BitSize + 7) / 8
	return map[string]any{"kty": "EC", "crv": crv, "kid": kid,
		"x": b64.EncodeToString(k.X.FillBytes(make([]byte, size))), "y": b64.EncodeToString(k.Y.FillBytes(make([]byte, size)))}
}

func jwkSet(keys ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return string(b)
}

func withMember(j map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for a, b := range j {
		out[a] = b
	}
	out[k] = v
	return out
}

// Spec: oauth-clients / Keys in the configuration
func TestClientKeysConfig(t *testing.T) {
	r, e := testRSAJWK(t, 2048, "r1"), testECJWK(t, elliptic.P256(), "P-256", "e1")
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "api", "redirect_uris": ["http://api.test/cb"],
		"token_endpoint_auth_method": "private_key_jwt", "require_signed_request_object": true, "jwks": `+jwkSet(r, e)+`}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cl := c.Clients[0]
	if cl.TokenEndpointAuthMethod != "private_key_jwt" || !cl.RequireSignedRequestObject || !strings.Contains(string(cl.JWKS), `"e1"`) {
		t.Fatalf("client keys not read: %+v", cl)
	}
	// A secret client may hold keys too (for request objects).
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "jwks": `+jwkSet(r)+`}]}`)); err != nil {
		t.Fatalf("secret client with keys: %v", err)
	}
}

// Spec: oauth-clients / Invalid key set in the configuration
func TestClientKeysConfigInvalid(t *testing.T) {
	r1, r2 := testRSAJWK(t, 2048, "r1"), testRSAJWK(t, 2048, "r2")
	for _, c := range []struct{ name, jwks, want string }{
		{"private part d", jwkSet(r1, withMember(r2, "d", "AQAB")), "private key part d"},
		{"1024-bit RSA", jwkSet(testRSAJWK(t, 1024, "small")), "2048 bits"},
		{"P-521", jwkSet(testECJWK(t, elliptic.P521(), "P-521", "e521")), "P-521"},
		{"use enc on EC", jwkSet(withMember(testECJWK(t, elliptic.P256(), "P-256", "e1"), "use", "enc")), "use"},
		{"duplicate kid", jwkSet(r1, withMember(r2, "kid", "r1")), `kid "r1" is used twice`},
		{"not a key set", `[1, 2]`, "keys"},
	} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "api", "client_secret": "s", "jwks": `+c.jwks+`}]}`))
		if err == nil || !strings.Contains(err.Error(), `client "api"`) || !strings.Contains(err.Error(), "jwks") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one naming the client, jwks and %q", c.name, err, c.want)
		}
	}
}

// Spec: oauth-clients / Oversize RSA key refused
func TestClientKeysConfigOversizeRSA(t *testing.T) {
	t.Parallel()
	n := make([]byte, 1025) // 8200 bits
	n[0], n[1024] = 0x80, 1
	big := withMember(testRSAJWK(t, 2048, "big"), "n", base64.RawURLEncoding.EncodeToString(n))
	_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "api", "client_secret": "s", "jwks": `+jwkSet(big)+`}]}`))
	if err == nil || !strings.Contains(err.Error(), `client "api"`) || !strings.Contains(err.Error(), "jwks") || !strings.Contains(err.Error(), "at most 8192 bits") {
		t.Errorf("8200-bit RSA key: error %v, want one naming the client, jwks and the 8192-bit limit", err)
	}
}

// Spec: oauth-clients / Invalid method settings
func TestClientAuthMethodConfigInvalid(t *testing.T) {
	keys := jwkSet(testRSAJWK(t, 2048, "r1"))
	for _, c := range []struct{ name, client string }{
		{"no jwks", `"token_endpoint_auth_method": "private_key_jwt"`},
		{"with a secret", `"token_endpoint_auth_method": "private_key_jwt", "client_secret": "s", "jwks": ` + keys},
		{"public", `"token_endpoint_auth_method": "private_key_jwt", "public": true, "jwks": ` + keys},
		{"tls_client_auth", `"token_endpoint_auth_method": "tls_client_auth", "client_secret": "s"`},
	} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "api", `+c.client+`}]}`))
		if err == nil || !strings.Contains(err.Error(), `client "api"`) || !strings.Contains(err.Error(), "token_endpoint_auth_method") {
			t.Errorf("%s: error %v, want one naming the client and token_endpoint_auth_method", c.name, err)
		}
	}
}

// Pushed authorization requests: the per-client requirement is read from
// the configuration.
func TestRequirePushedAuthorizationRequestsConfig(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s",
		"redirect_uris": ["http://app.test/cb"], "require_pushed_authorization_requests": true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Clients[0].RequirePushedAuthorizationRequests {
		t.Fatalf("require_pushed_authorization_requests not read: %+v", c.Clients[0])
	}
}

// Spec: oauth-clients / Secret too short
func TestClientSecretJWTConfig(t *testing.T) {
	load := func(secret string) (*Config, error) {
		s := ""
		if secret != "" {
			s = `, "client_secret": "` + secret + `"`
		}
		return Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "hs", "token_endpoint_auth_method": "client_secret_jwt"`+s+`}]}`))
	}
	for name, secret := range map[string]string{"31 characters": strings.Repeat("x", 31), "no secret": ""} {
		_, err := load(secret)
		if err == nil || !strings.Contains(err.Error(), `"hs"`) || !strings.Contains(err.Error(), "client_secret_jwt") || !strings.Contains(err.Error(), "32") {
			t.Errorf("%s: error %v", name, err)
		}
	}
	c, err := load(strings.Repeat("x", 32))
	if err != nil || c.Clients[0].TokenEndpointAuthMethod != AuthClientSecretJWT {
		t.Fatalf("32 characters: %v", err)
	}
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "hs", "token_endpoint_auth_method": "client_secret_jwt", "public": true}]}`)); err == nil {
		t.Error("a public client_secret_jwt client loaded")
	}
}
