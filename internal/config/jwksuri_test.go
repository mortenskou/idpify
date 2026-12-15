package config

import (
	"crypto/elliptic"
	"testing"
)

func TestJWKSURIConfig(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "k", "token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://app.test/jwks", "redirect_uris": ["http://app.test/cb"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Clients[0].JWKSURI; got != "https://app.test/jwks" {
		t.Errorf("jwks_uri %q", got)
	}
}

// Spec: oauth-clients / Both or a bad URL
func TestJWKSURIConfigInvalid(t *testing.T) {
	t.Parallel()
	set := jwkSet(testECJWK(t, elliptic.P256(), "P-256", "k1"))
	for name, member := range map[string]string{
		"both":      `"jwks": ` + set + `, "jwks_uri": "https://app.test/jwks"`,
		"file":      `"jwks_uri": "file:///etc/keys"`,
		"relative":  `"jwks_uri": "/jwks"`,
		"user info": `"jwks_uri": "http://user@app.test/jwks"`,
		"fragment":  `"jwks_uri": "http://app.test/jwks#k"`,
		"no host":   `"jwks_uri": "http:///jwks"`,
	} {
		wantLoadErr(t, name, `{`+minimalAdmin+`, "clients": [{"client_id": "k", "token_endpoint_auth_method": "private_key_jwt", `+member+`, "redirect_uris": ["http://app.test/cb"]}]}`, `"k"`, "jwks_uri")
	}
	for _, ok := range []string{"http://app.test/jwks", "https://app.test:8443/.well-known/jwks.json?x=1"} {
		if !ValidJWKSURI(ok) {
			t.Errorf("%s refused", ok)
		}
	}
}
