package config

import "testing"

// Spec: oauth-clients / Invalid issuer settings
func TestSoftwareStatementIssuers(t *testing.T) {
	keys := jwkSet(testRSAJWK(t, 2048, "d1"))
	cfg := func(ss string) string {
		return `{` + minimalAdmin + `, "registration": {"enabled": true, "software_statements": ` + ss + `}}`
	}
	wantLoadErr(t, "repeated", cfg(`{"issuers": [{"issuer": "https://dir.test", "jwks": `+keys+`}, {"issuer": "https://dir.test", "jwks": `+keys+`}]}`),
		"registration.software_statements", "https://dir.test")
	wantLoadErr(t, "empty issuer", cfg(`{"issuers": [{"issuer": "", "jwks": `+keys+`}]}`), "registration.software_statements")
	wantLoadErr(t, "empty key set", cfg(`{"issuers": [{"issuer": "https://dir.test", "jwks": {"keys": []}}]}`), "registration.software_statements", "https://dir.test")
	wantLoadErr(t, "required without issuers", cfg(`{"required": true}`), "registration.software_statements", "required")
	c, err := Load(writeConfig(t, cfg(`{"issuers": [{"issuer": "https://dir.test", "jwks": `+keys+`}], "required": true}`)))
	if err != nil || len(c.Registration.SoftwareStatements.Issuers) != 1 || !c.Registration.SoftwareStatements.Required {
		t.Fatalf("valid: %v", err)
	}
}
