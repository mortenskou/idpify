package config

import (
	"os"
	"strings"
	"testing"
)

// Settings for running IdPify from a pipeline (openspec change
// config-for-pipelines).

func TestEnvSubstitution(t *testing.T) {
	// Spec: operation / Variable replaced
	t.Run("variable replaced", func(t *testing.T) {
		t.Setenv("IDP_ADMIN_PASSWORD", "s3cret")
		c, err := Load(writeConfig(t, `{"admin": {"username": "admin", "password": "${IDP_ADMIN_PASSWORD}"}}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.Admin.Password != "s3cret" {
			t.Fatalf("password %q", c.Admin.Password)
		}
	})

	// Spec: operation / Default used
	t.Run("default used", func(t *testing.T) {
		t.Setenv("IDP_ISSUER", "")
		c, err := Load(writeConfig(t, `{"issuer": "${IDP_ISSUER:-http://localhost:9000}", `+minimalAdmin+`}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.Issuer != "http://localhost:9000" {
			t.Fatalf("issuer %q", c.Issuer)
		}
		// A set variable wins over the default.
		t.Setenv("IDP_ISSUER", "http://idp.test")
		if c, err = Load(writeConfig(t, `{"issuer": "${IDP_ISSUER:-http://localhost:9000}", `+minimalAdmin+`}`)); err != nil || c.Issuer != "http://idp.test" {
			t.Fatalf("issuer %+v %v", c, err)
		}
	})

	// Spec: operation / Several variables and plain text in one value
	t.Run("several variables", func(t *testing.T) {
		t.Setenv("HOST", "app.test")
		t.Setenv("PORT", "8443")
		c, err := Load(writeConfig(t, `{"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://${HOST}:${PORT}/callback"]}], `+minimalAdmin+`}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Clients[0].RedirectURIs[0]; got != "https://app.test:8443/callback" {
			t.Fatalf("redirect URI %q", got)
		}
	})

	// Spec: operation / Value that looks like JSON stays a string
	t.Run("JSON-looking value", func(t *testing.T) {
		t.Setenv("SECRET", `"," "admin": true`)
		c, err := Load(writeConfig(t, `{"clients": [{"client_id": "web", "client_secret": "${SECRET}"}], "users": [{"username": "u", "password": "p"}], `+minimalAdmin+`}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.Clients[0].ClientSecret != `"," "admin": true` || c.Users[0].Admin || len(c.Clients) != 1 {
			t.Fatalf("secret %q, user admin %v", c.Clients[0].ClientSecret, c.Users[0].Admin)
		}
	})

	// Spec: operation / Literal dollar sign
	t.Run("literal dollar sign", func(t *testing.T) {
		c, err := Load(writeConfig(t, `{"users": [{"username": "a", "password": "pa$${word}"}, {"username": "b", "password": "pa$word"}], `+minimalAdmin+`}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.Users[0].Password != "pa${word}" || c.Users[1].Password != "pa$word" {
			t.Fatalf("passwords %q %q", c.Users[0].Password, c.Users[1].Password)
		}
	})

	// Spec: operation / Unset variable
	t.Run("unset variable", func(t *testing.T) {
		_, err := Load(writeConfig(t, `{"admin": {"username": "admin", "password": "${IDP_MISSING_FOR_TEST}"}}`))
		if err == nil || !strings.Contains(err.Error(), "IDP_MISSING_FOR_TEST") {
			t.Fatalf("error %v does not name the variable", err)
		}
	})

	// Spec: operation / Malformed reference
	t.Run("malformed reference", func(t *testing.T) {
		for _, v := range []string{"${UNCLOSED", "${}", "${1BAD}", "${A-B}"} {
			_, err := Load(writeConfig(t, `{"admin": {"username": "admin", "password": "`+v+`"}}`))
			if err == nil || !strings.Contains(err.Error(), v) {
				t.Errorf("%q: error %v does not quote the text", v, err)
			}
		}
	})

	// Lifetimes are checked after substitution.
	t.Run("lifetime from a variable", func(t *testing.T) {
		t.Setenv("TTL", "0s")
		if _, err := Load(writeConfig(t, `{"tokens": {"session_ttl": "${TTL}"}, `+minimalAdmin+`}`)); err == nil {
			t.Fatal("0s from a variable accepted")
		}
		t.Setenv("TTL", "")
		c, err := Load(writeConfig(t, `{"tokens": {"session_ttl": "${TTL:-2h}"}, `+minimalAdmin+`}`))
		if err != nil || c.Tokens.SessionTTL.String() != "2h0m0s" {
			t.Fatalf("session ttl %+v %v", c, err)
		}
	})
}

func TestChoiceValues(t *testing.T) {
	sp := func(field, value string) string {
		return `{"entity_id": "sp-` + field + `-` + value + `", "acs_urls": ["https://sp/acs"], "` + field + `": "` + value + `"}`
	}
	// Spec: operation / Accepted values
	t.Run("accepted values", func(t *testing.T) {
		var clients, sps, users []string
		for _, m := range []string{"", "optional", "required", "none"} {
			clients = append(clients, `{"client_id": "mfa-`+m+`", "public": true, "mfa": "`+m+`"}`)
			sps = append(sps, sp("mfa", m))
		}
		for _, m := range []string{"", "optional", "required"} {
			users = append(users, `{"username": "u-`+m+`", "mfa": "`+m+`"}`)
		}
		for _, f := range []string{"", "expired", "wrong_audience", "wrong_issuer", "bad_signature", "missing_nonce", "wrong_nonce", "unknown_kid"} {
			clients = append(clients, `{"client_id": "fault-`+f+`", "public": true, "fault": "`+f+`"}`)
		}
		for _, f := range []string{"", "expired", "wrong_audience", "wrong_issuer", "bad_signature", "unsigned"} {
			sps = append(sps, sp("fault", f))
		}
		for field, values := range map[string][]string{
			"nameid_format": {"email", "persistent", "transient", "unspecified",
				"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
				"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"},
			"slo_binding": {"redirect", "post", "POST", "Redirect",
				"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
			"encryption_method": {"aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc",
				"http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm",
				"http://www.w3.org/2001/04/xmlenc#aes256-cbc", "http://www.w3.org/2001/04/xmlenc#aes128-cbc"},
			"key_transport": {"rsa-oaep-mgf1p", "rsa-oaep",
				"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep"},
		} {
			for _, v := range append(values, "") {
				sps = append(sps, sp(field, v))
			}
		}
		body := `{"clients": [` + strings.Join(clients, ",") + `], "service_providers": [` + strings.Join(sps, ",") +
			`], "users": [` + strings.Join(users, ",") + `], ` + minimalAdmin + `}`
		if _, err := Load(writeConfig(t, body)); err != nil {
			t.Fatal(err)
		}
	})

	refused := func(t *testing.T, body string, want ...string) {
		t.Helper()
		_, err := Load(writeConfig(t, body))
		if err == nil {
			t.Fatalf("accepted: %s", body)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("error %q does not mention %q", err, w)
			}
		}
	}

	// Spec: operation / User MFA policy none
	t.Run("user MFA policy none", func(t *testing.T) {
		refused(t, `{"users": [{"username": "carol", "mfa": "none"}], `+minimalAdmin+`}`, `user "carol"`, "mfa", `"none"`, "optional, required")
		refused(t, `{"admin": {"username": "admin", "password": "pw", "mfa": "always"}}`, "admin", "mfa", `"always"`)
	})

	// Spec: operation / Misspelled MFA policy
	t.Run("misspelled MFA policy", func(t *testing.T) {
		refused(t, `{"clients": [{"client_id": "web", "public": true, "mfa": "requird"}], `+minimalAdmin+`}`,
			`client "web"`, "mfa", `"requird"`, "optional, required, none")
	})

	// Spec: operation / Fault of the other protocol
	t.Run("fault of the other protocol", func(t *testing.T) {
		refused(t, `{"clients": [{"client_id": "web", "public": true, "fault": "unsigned"}], `+minimalAdmin+`}`, `client "web"`, "fault", `"unsigned"`)
		refused(t, `{"service_providers": [`+sp("fault", "missing_nonce")+`], `+minimalAdmin+`}`, `service provider "sp-fault-missing_nonce"`, "fault")
	})

	// Spec: operation / Unknown SAML setting
	t.Run("unknown SAML setting", func(t *testing.T) {
		for _, field := range []string{"mfa", "nameid_format", "slo_binding", "encryption_method", "key_transport"} {
			refused(t, `{"service_providers": [`+sp(field, "bogus")+`], `+minimalAdmin+`}`, `service provider "sp-`+field+`-bogus"`, field, `"bogus"`)
		}
	})
}

func TestPipelineSettings(t *testing.T) {
	refused := func(t *testing.T, body string, want ...string) {
		t.Helper()
		_, err := Load(writeConfig(t, body))
		if err == nil {
			t.Fatalf("accepted: %s", body)
		}
		for _, w := range want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("error %q does not mention %q", err, w)
			}
		}
	}

	// Spec: operation / Valid pipeline settings
	t.Run("valid", func(t *testing.T) {
		c, err := Load(writeConfig(t, `{"seed_mode": "overwrite", "signing": {"key": "k.pem", "certificate": "c.pem"},
			"admin": {"id": "admin-1", "username": "admin", "password": "pw"},
			"users": [{"id": "alice.test", "username": "alice"}, {"id": "Bob_2~x", "username": "bob"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if c.SeedMode != "overwrite" || c.Admin.ID != "admin-1" || c.Users[0].ID != "alice.test" {
			t.Fatalf("%+v", c)
		}
		// create is accepted when written, too.
		if _, err := Load(writeConfig(t, `{"seed_mode": "create", `+minimalAdmin+`}`)); err != nil {
			t.Fatal(err)
		}
	})

	// Spec: operation / Unknown seed mode
	t.Run("unknown seed mode", func(t *testing.T) {
		refused(t, `{"seed_mode": "replace", `+minimalAdmin+`}`, "seed_mode", `"replace"`, "create, overwrite")
	})

	// Spec: operation / Half a signing key
	t.Run("half a signing key", func(t *testing.T) {
		refused(t, `{"signing": {"key": "k.pem"}, `+minimalAdmin+`}`, "signing.key", "signing.certificate")
		refused(t, `{"signing": {"certificate": "c.pem"}, `+minimalAdmin+`}`, "signing.key", "signing.certificate")
	})

	// Spec: operation / Invalid user ID
	t.Run("invalid user ID", func(t *testing.T) {
		for _, id := range []string{"a b", "x/y", strings.Repeat("a", 65), "ü"} {
			refused(t, `{"users": [{"id": "`+id+`", "username": "alice"}], `+minimalAdmin+`}`, `user "alice"`, "id")
		}
		refused(t, `{"admin": {"id": "a/b", "username": "admin", "password": "pw"}}`, "admin", "id")
	})

	// Spec: operation / No fixed ID
	t.Run("no fixed ID", func(t *testing.T) {
		c, err := Load(writeConfig(t, `{"users": [{"id": "", "username": "alice"}, {"username": "bob"}], `+minimalAdmin+`}`))
		if err != nil || c.Users[0].ID != "" || c.Users[1].ID != "" {
			t.Fatalf("%+v %v", c, err)
		}
		if _, err := Load(writeConfig(t, `{"users": [{"id": "`+strings.Repeat("a", 64)+`", "username": "alice"}], `+minimalAdmin+`}`)); err != nil {
			t.Fatalf("64 characters refused: %v", err)
		}
	})

	// Spec: operation / Duplicate user ID
	t.Run("duplicate user ID", func(t *testing.T) {
		refused(t, `{"users": [{"id": "u1", "username": "alice"}, {"id": "u1", "username": "bob"}], `+minimalAdmin+`}`, `"u1"`)
		refused(t, `{"admin": {"id": "u1", "username": "admin", "password": "pw"}, "users": [{"id": "u1", "username": "alice"}]}`, `"u1"`)
	})
}

// Spec: operation / Admin cannot be disabled from the file
func TestAdminCannotBeDisabled(t *testing.T) {
	_, err := Load(writeConfig(t, `{"admin": {"username": "admin", "password": "pw", "disabled": true}}`))
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("error %v does not name the field", err)
	}
}

// The CI example in docs/ci.md is a working configuration.
func TestDocsCIExampleLoads(t *testing.T) {
	page, err := os.ReadFile("../../docs/ci.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(page), "<!-- ci-example")
	if !ok {
		t.Fatal("docs/ci.md has no ci-example marker")
	}
	_, rest, _ = strings.Cut(rest, "```json\n")
	example, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("ci-example is not followed by a json block")
	}
	t.Setenv("IDP_ADMIN_PASSWORD", "admin-secret")
	t.Setenv("IDP_CLIENT_SECRET", "client-secret")
	t.Setenv("APP_URL", "http://app.test")
	t.Setenv("IDP_TEST_API_KEY", "test-api-key-0123456789")
	c, err := Load(writeConfig(t, example))
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Password != "admin-secret" || c.Clients[0].RedirectURIs[0] != "http://app.test/callback" ||
		c.Signing.Key != "./ci/signing.key" || c.TestMode.APIKey != "test-api-key-0123456789" || c.Users[0].ID != "alice-1" || !c.Users[2].Disabled {
		t.Fatalf("example loaded as %+v", c)
	}
	// Without the pipeline's variables it names the first one missing.
	os.Unsetenv("IDP_ADMIN_PASSWORD")
	if _, err := Load(writeConfig(t, example)); err == nil || !strings.Contains(err.Error(), "IDP_ADMIN_PASSWORD") {
		t.Fatalf("missing variable: %v", err)
	}
}

func TestEntraTenantID(t *testing.T) {
	// Spec: emulation-profiles / Valid tenant ID
	c, err := Load(writeConfig(t, `{"entra": {"tenant_id": "6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC"}, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Entra.TenantID != "6f1c2e4a-0b9d-4c3e-8a7f-123456789abc" {
		t.Fatalf("tenant ID %q", c.Entra.TenantID)
	}
	if c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`)); err != nil || c.Entra.TenantID != "" {
		t.Fatalf("default tenant: %+v %v", c, err)
	}
	// Spec: emulation-profiles / Invalid tenant ID
	for _, v := range []string{"contoso.onmicrosoft.com", "6f1c2e4a0b9d4c3e8a7f123456789abc", "6f1c2e4a-0b9d-4c3e-8a7f-123456789abg", "common", "{6f1c2e4a-0b9d-4c3e-8a7f-123456789abc}"} {
		_, err := Load(writeConfig(t, `{"entra": {"tenant_id": "`+v+`"}, `+minimalAdmin+`}`))
		if err == nil || !strings.Contains(err.Error(), "entra.tenant_id") {
			t.Errorf("%q: error %v", v, err)
		}
	}
}

func TestTestModeSettings(t *testing.T) {
	c, err := Load(writeConfig(t, `{"test_mode": {"password_grant": true, "api_key": "0123456789abcdef"}, `+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.TestMode.PasswordGrant || c.TestMode.APIKey != "0123456789abcdef" {
		t.Fatalf("test mode: %+v", c.TestMode)
	}
	if c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`)); err != nil || c.TestMode.PasswordGrant || c.TestMode.APIKey != "" {
		t.Fatalf("test mode defaults: %+v %v", c, err)
	}
	// Spec: operation / Short key
	_, err = Load(writeConfig(t, `{"test_mode": {"api_key": "0123456789abcde"}, `+minimalAdmin+`}`))
	if err == nil || !strings.Contains(err.Error(), "test_mode.api_key") {
		t.Fatalf("15-character key: %v", err)
	}
}

func TestSessionsSetting(t *testing.T) {
	// Spec: sessions-and-logout / Setting loaded
	c, err := Load(writeConfig(t, `{"sessions": {"persist": true}, "data_dir": "./d", `+minimalAdmin+`}`))
	if err != nil || !c.Sessions.Persist {
		t.Fatalf("persist: %+v %v", c, err)
	}
	if c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`)); err != nil || c.Sessions.Persist {
		t.Fatalf("persist default: %v", err)
	}
	// Spec: sessions-and-logout / Persistence in memory refused
	_, err = Load(writeConfig(t, `{"sessions": {"persist": true}, "in_memory": true, `+minimalAdmin+`}`))
	if err == nil || !strings.Contains(err.Error(), "sessions.persist") || !strings.Contains(err.Error(), "in_memory") {
		t.Fatalf("persist in memory: %v", err)
	}
}

func TestRegistrationSettings(t *testing.T) {
	c, err := Load(writeConfig(t, `{"registration": {"enabled": true, "initial_access_token": "0123456789abcdef"}, `+minimalAdmin+`}`))
	if err != nil || !c.Registration.Enabled || c.Registration.InitialAccessToken != "0123456789abcdef" {
		t.Fatalf("registration: %+v %v", c, err)
	}
	if c, err = Load(writeConfig(t, `{`+minimalAdmin+`}`)); err != nil || c.Registration.Enabled {
		t.Fatalf("registration default: %v", err)
	}
	// Spec: oauth-clients / Short initial access token
	_, err = Load(writeConfig(t, `{"registration": {"enabled": true, "initial_access_token": "0123456789abcde"}, `+minimalAdmin+`}`))
	if err == nil || !strings.Contains(err.Error(), "registration.initial_access_token") {
		t.Fatalf("15-character token: %v", err)
	}
	_, err = Load(writeConfig(t, `{"registration": {"initial_access_token": "0123456789abcdef"}, `+minimalAdmin+`}`))
	if err == nil || !strings.Contains(err.Error(), "registration.enabled") {
		t.Fatalf("token without enabled: %v", err)
	}
}

func TestClientConsentSetting(t *testing.T) {
	c, err := Load(writeConfig(t, `{"clients": [{"client_id": "web", "client_secret": "s", "consent": true}, {"client_id": "spa", "public": true}], `+minimalAdmin+`}`))
	if err != nil || !c.Clients[0].Consent || c.Clients[1].Consent {
		t.Fatalf("client consent: %+v %v", c, err)
	}
}
