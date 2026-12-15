package config

import (
	"slices"
	"testing"
)

// Spec: oidc / Invalid required scope
func TestConfigRequiredScopes(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, corsClient(`, "consent": true, "required_scopes": ["email", "api://x/read"]`)))
	if err != nil || !slices.Equal(c.Clients[0].RequiredScopes, []string{"email", "api://x/read"}) {
		t.Fatalf("required_scopes: %v %v", err, c.Clients)
	}
	for _, bad := range []string{`a b`, ``, `a\"b`} {
		wantLoadErr(t, bad, corsClient(`, "required_scopes": ["`+bad+`"]`), "spa", "required_scopes")
	}
}
