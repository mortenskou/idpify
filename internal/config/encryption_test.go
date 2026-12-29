package config

import (
	"crypto/elliptic"
	"strings"
	"testing"
)

// Spec: oidc / Userinfo algorithm refused
// (the configuration's half; the admin form and registration are in
// internal/server)
func TestUserinfoAlgRefusedInConfig(t *testing.T) {
	client := func(alg string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "0123456789abcdef0123456789abcdef", "redirect_uris": ["http://a.test/cb"], "userinfo_signed_response_alg": "` + alg + `"}]`
	}
	wantLoadErr(t, "ES256 not enabled", client("ES256")+`}`, `"web"`, "userinfo_signed_response_alg", "ES256")
	wantLoadErr(t, "none", client("none")+`}`, `"web"`, "userinfo_signed_response_alg", "none")
	wantLoadErr(t, "HS256", client("HS256")+`, "signing": {"algorithms": ["HS256"]}}`, `"web"`, "userinfo_signed_response_alg", "HS256")
	c, err := Load(writeConfig(t, client("ES256")+`, "signing": {"algorithms": ["ES256"]}}`))
	if err != nil || c.Clients[0].UserinfoAlg != "ES256" {
		t.Fatalf("enabled: %v", err)
	}
}

// Spec: oidc / Encryption settings refused
// (the configuration's half; registration is in internal/server)
func TestIDTokenEncryptionRefusedInConfig(t *testing.T) {
	enc := jwkSet(withMember(testRSAJWK(t, 2048, "e1"), "use", "enc"))
	sig := jwkSet(testRSAJWK(t, 2048, "s1"))
	client := func(jwks, settings string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "jwks": ` + jwks + settings + `}]}`
	}
	wantLoadErr(t, "enc without alg", client(enc, `, "id_token_encrypted_response_enc": "A128GCM"`), `"web"`, "id_token_encrypted_response_enc", "id_token_encrypted_response_alg")
	wantLoadErr(t, "RSA1_5", client(enc, `, "id_token_encrypted_response_alg": "RSA1_5"`), `"web"`, "id_token_encrypted_response_alg", "RSA-OAEP")
	wantLoadErr(t, "ECDH-ES", client(enc, `, "id_token_encrypted_response_alg": "ECDH-ES"`), `"web"`, "id_token_encrypted_response_alg", "RSA-OAEP")
	wantLoadErr(t, "A192GCM", client(enc, `, "id_token_encrypted_response_alg": "RSA-OAEP", "id_token_encrypted_response_enc": "A192GCM"`), `"web"`, "id_token_encrypted_response_enc", "A128CBC-HS256")
	wantLoadErr(t, "no enc key", client(sig, `, "id_token_encrypted_response_alg": "RSA-OAEP"`), `"web"`, "id_token_encrypted_response_alg", "use enc")
	wantLoadErr(t, "no keys", `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "id_token_encrypted_response_alg": "RSA-OAEP"}]}`, `"web"`, "id_token_encrypted_response_alg", "jwks")
	c, err := Load(writeConfig(t, client(enc, `, "id_token_encrypted_response_alg": "RSA-OAEP-256", "id_token_encrypted_response_enc": "A256GCM"`)))
	if err != nil || c.Clients[0].IDTokenEncAlg != "RSA-OAEP-256" || c.Clients[0].IDTokenEncEnc != "A256GCM" {
		t.Fatalf("valid: %v", err)
	}
	// With jwks_uri the key is checked when a token is issued.
	if _, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "jwks_uri": "https://app.test/jwks", "id_token_encrypted_response_alg": "RSA-OAEP"}]}`)); err != nil {
		t.Fatalf("jwks_uri: %v", err)
	}
	// An EC key with use enc is refused as a key (oauth-clients).
	_, err = Load(writeConfig(t, client(jwkSet(withMember(testECJWK(t, elliptic.P256(), "P-256", "e"), "use", "enc")), "")))
	if err == nil || !strings.Contains(err.Error(), "use enc") {
		t.Fatalf("EC enc key: %v", err)
	}
}
