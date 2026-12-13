package config

import (
	"strings"
	"testing"
)

// Spec: operation / Variables substituted in the variable's configuration
// Not parallel: t.Setenv.
func TestParseSubstitutesVariables(t *testing.T) {
	t.Setenv("IDP_ADMIN_PASSWORD", "s3cret")
	c, err := Parse("IDPIFY_CONFIG", []byte(`{"admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Password != "s3cret" {
		t.Fatalf("password %q", c.Admin.Password)
	}
}

// Spec: operation / Invalid configuration in the variable
func TestParseNamesSource(t *testing.T) {
	t.Parallel()
	c, err := Parse("IDPIFY_CONFIG", []byte(`{"isuer": "http://localhost:8080"}`))
	if c != nil || err == nil {
		t.Fatalf("got %v, %v; want an error", c, err)
	}
	if msg := err.Error(); !strings.HasPrefix(msg, "IDPIFY_CONFIG: ") || !strings.Contains(msg, `"isuer"`) {
		t.Fatalf("error %q", msg)
	}
	// Every kind of error carries the source: syntax, trailing content,
	// substitution, lifetimes, validation.
	for _, body := range []string{
		`{`,
		`{} {}`,
		`{"issuer": "${not valid}"}`,
		`{"tokens": {"session_ttl": "0s"}, ` + minimalAdmin + `}`,
		`{}`,
	} {
		if _, err := Parse("IDPIFY_CONFIG", []byte(body)); err == nil || !strings.HasPrefix(err.Error(), "IDPIFY_CONFIG: ") {
			t.Errorf("%s: error %v", body, err)
		}
	}
}
