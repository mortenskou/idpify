package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const minimalAdmin = `"admin": {"username": "admin", "password": "pw"}`

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Spec: operation / Minimal configuration
func TestLoadDefaults(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "http://localhost:8080" || c.Listen != ":8080" || c.DataDir != "./data" {
		t.Errorf("issuer/listen/data_dir defaults: %q %q %q", c.Issuer, c.Listen, c.DataDir)
	}
	if c.TrustProxy {
		t.Error("trust_proxy is on by default")
	}
	if c.InMemory || c.TLS.SelfSigned || c.TLS.Cert != "" || c.TLS.Key != "" {
		t.Errorf("unexpected storage/TLS defaults: %+v %+v", c.InMemory, c.TLS)
	}
	if c.Admin.Username != "admin" || c.Admin.Password != "pw" || c.Admin.Name != "Administrator" || c.Admin.MFA != "" {
		t.Errorf("admin: %+v", c.Admin)
	}
	if c.WebAuthn.RPID != "localhost" || c.WebAuthn.RPName != "IdPify" {
		t.Errorf("webauthn: %+v", c.WebAuthn)
	}
	if !reflect.DeepEqual(c.WebAuthn.Origins, []string{"http://localhost:8080"}) {
		t.Errorf("origins: %v", c.WebAuthn.Origins)
	}
	// Spec: sessions-and-logout / Default lifetime
	if c.Tokens.AccessTokenTTL.Duration != time.Hour ||
		c.Tokens.IDTokenTTL.Duration != time.Hour ||
		c.Tokens.RefreshTokenTTL.Duration != 24*time.Hour ||
		c.Tokens.SessionTTL.Duration != 8*time.Hour {
		t.Errorf("token TTL defaults: %+v", c.Tokens)
	}
	if c.TestMode.MagicOTP != "" || c.TestMode.ShowTOTPCodes {
		t.Errorf("test mode must be off by default: %+v", c.TestMode)
	}
	if c.SeedMode != "create" || c.Signing.Key != "" || c.Signing.Certificate != "" || c.Admin.ID != "" {
		t.Errorf("seed mode %q, signing %+v, admin id %q", c.SeedMode, c.Signing, c.Admin.ID)
	}
	if len(c.Users) != 0 || len(c.Clients) != 0 || len(c.ServiceProviders) != 0 {
		t.Errorf("unexpected seed data")
	}
	if c.Secure() {
		t.Error("http issuer reported as secure")
	}
}

// Spec: operation / Explicit values
func TestLoadExplicitValues(t *testing.T) {
	c, err := Load(writeConfig(t, `{
		"issuer": "https://idp.example.test:8443",
		"listen": "127.0.0.1:8443",
		"data_dir": "/var/lib/idp",
		"in_memory": true,
		"trust_proxy": true,
		"seed_mode": "overwrite",
		"signing": {"key": "signing.key", "certificate": "signing.crt"},
		"tls": {"cert": "c.pem", "key": "k.pem", "self_signed": true},
		"admin": {"id": "root-1", "username": "root", "password": "s3cret", "email": "root@example.test", "name": "Root", "mfa": "required"},
		"webauthn": {"rp_id": "example.test", "rp_name": "Example", "origins": ["https://a.example.test", "https://b.example.test"]},
		"tokens": {"access_token_ttl": "5m", "id_token_ttl": "90s", "refresh_token_ttl": "720h", "session_ttl": "1h30m"},
		"test_mode": {"magic_otp": "000000", "show_totp_codes": true},
		"users": [{"id": "alice.test", "disabled": true, "username": "alice", "password": "pw", "email": "alice@example.test", "name": "Alice",
			"groups": ["dev", "ops"], "claims": {"department": "R&D", "level": 3}, "admin": true, "mfa": "required",
			"totp_secret": "JBSWY3DPEHPK3PXP"}],
		"clients": [
			{"client_id": "web", "client_secret": "shh", "name": "Web", "redirect_uris": ["http://localhost:3000/cb"],
			 "post_logout_redirect_uris": ["http://localhost:3000/"], "mfa": "optional", "fault": "expired"},
			{"client_id": "spa", "public": true, "redirect_uris": ["http://localhost:3001/cb"]}
		],
		"service_providers": [{"entity_id": "https://sp.example.test/metadata", "name": "SP",
			"acs_urls": ["https://sp.example.test/acs"], "nameid_format": "email", "mfa": "none", "sign_response": true,
			"certificate": "CERT", "require_signed_requests": true, "fault": "unsigned",
			"slo_url": "https://sp.example.test/slo", "slo_binding": "post",
			"encrypt_assertions": true, "encryption_certificate": "ENC", "encryption_method": "aes128-cbc", "key_transport": "rsa-oaep"}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://idp.example.test:8443" || c.Listen != "127.0.0.1:8443" || c.DataDir != "/var/lib/idp" || !c.InMemory || !c.TrustProxy {
		t.Errorf("top level: %+v", c)
	}
	if c.SeedMode != "overwrite" || c.Signing.Key != "signing.key" || c.Signing.Certificate != "signing.crt" {
		t.Errorf("seed mode %q, signing %+v", c.SeedMode, c.Signing)
	}
	if c.TLS.Cert != "c.pem" || c.TLS.Key != "k.pem" || !c.TLS.SelfSigned {
		t.Errorf("tls: %+v", c.TLS)
	}
	if want := (Admin{ID: "root-1", Username: "root", Password: "s3cret", Email: "root@example.test", Name: "Root", MFA: "required"}); c.Admin != want {
		t.Errorf("admin: %+v", c.Admin)
	}
	// Explicit WebAuthn settings win over the issuer-derived defaults.
	if c.WebAuthn.RPID != "example.test" || c.WebAuthn.RPName != "Example" ||
		!reflect.DeepEqual(c.WebAuthn.Origins, []string{"https://a.example.test", "https://b.example.test"}) {
		t.Errorf("webauthn: %+v", c.WebAuthn)
	}
	if c.Tokens.AccessTokenTTL.Duration != 5*time.Minute ||
		c.Tokens.IDTokenTTL.Duration != 90*time.Second ||
		c.Tokens.RefreshTokenTTL.Duration != 720*time.Hour ||
		c.Tokens.SessionTTL.Duration != 90*time.Minute {
		t.Errorf("tokens: %+v", c.Tokens)
	}
	if c.TestMode.MagicOTP != "000000" || !c.TestMode.ShowTOTPCodes {
		t.Errorf("test mode: %+v", c.TestMode)
	}
	wantUser := UserSeed{ID: "alice.test", Disabled: true, Username: "alice", Password: "pw", Email: "alice@example.test", Name: "Alice",
		Groups: []string{"dev", "ops"}, Claims: map[string]any{"department": "R&D", "level": float64(3)},
		Admin: true, MFA: "required", TOTPSecret: "JBSWY3DPEHPK3PXP"}
	if len(c.Users) != 1 || !reflect.DeepEqual(c.Users[0], wantUser) {
		t.Errorf("users: %+v", c.Users)
	}
	wantClients := []ClientSeed{
		{ClientID: "web", ClientSecret: "shh", Name: "Web", RedirectURIs: []string{"http://localhost:3000/cb"},
			PostLogoutRedirectURIs: []string{"http://localhost:3000/"}, MFA: "optional", Fault: "expired"},
		{ClientID: "spa", Public: true, RedirectURIs: []string{"http://localhost:3001/cb"}},
	}
	if !reflect.DeepEqual(c.Clients, wantClients) {
		t.Errorf("clients: %+v", c.Clients)
	}
	wantSP := SPSeed{EntityID: "https://sp.example.test/metadata", Name: "SP", ACSURLs: []string{"https://sp.example.test/acs"},
		NameIDFormat: "email", MFA: "none", SignResponse: true, Certificate: "CERT", RequireSignedRequests: true,
		Fault: "unsigned", SLOURL: "https://sp.example.test/slo", SLOBinding: "post", EncryptAssertions: true,
		EncryptionCertificate: "ENC", EncryptionMethod: "aes128-cbc", KeyTransport: "rsa-oaep"}
	if len(c.ServiceProviders) != 1 || !reflect.DeepEqual(c.ServiceProviders[0], wantSP) {
		t.Errorf("service providers: %+v", c.ServiceProviders)
	}
	if !c.Secure() {
		t.Error("https issuer not reported as secure")
	}
}

// Spec: operation / Derived values
func TestIssuerDerivedDefaults(t *testing.T) {
	cases := []struct {
		issuer     string
		wantIssuer string
		wantRPID   string
		wantOrigin string
		wantSecure bool
	}{
		{"http://localhost:8080/", "http://localhost:8080", "localhost", "http://localhost:8080", false},
		{"https://idp.example.test///", "https://idp.example.test", "idp.example.test", "https://idp.example.test", true},
		{"https://idp.example.test:8443", "https://idp.example.test:8443", "idp.example.test", "https://idp.example.test:8443", true},
		{"http://127.0.0.1:9000", "http://127.0.0.1:9000", "127.0.0.1", "http://127.0.0.1:9000", false},
		{"http://[::1]:8080/", "http://[::1]:8080", "::1", "http://[::1]:8080", false},
		// A path is kept in the issuer but is not part of the WebAuthn origin.
		{"https://example.test/idp/", "https://example.test/idp", "example.test", "https://example.test", true},
	}
	for _, tc := range cases {
		c, err := Load(writeConfig(t, `{"issuer": "`+tc.issuer+`", `+minimalAdmin+`}`))
		if err != nil {
			t.Errorf("%s: %v", tc.issuer, err)
			continue
		}
		if c.Issuer != tc.wantIssuer {
			t.Errorf("%s: issuer %q, want %q", tc.issuer, c.Issuer, tc.wantIssuer)
		}
		if c.WebAuthn.RPID != tc.wantRPID {
			t.Errorf("%s: rp_id %q, want %q", tc.issuer, c.WebAuthn.RPID, tc.wantRPID)
		}
		if !reflect.DeepEqual(c.WebAuthn.Origins, []string{tc.wantOrigin}) {
			t.Errorf("%s: origins %v, want [%s]", tc.issuer, c.WebAuthn.Origins, tc.wantOrigin)
		}
		if c.Secure() != tc.wantSecure {
			t.Errorf("%s: Secure() = %v", tc.issuer, c.Secure())
		}
	}
}

// Spec: operation / Derived values
func TestSecure(t *testing.T) {
	for issuer, want := range map[string]bool{
		"https://idp.example.test": true,
		"http://idp.example.test":  false,
		"http://https.example":     false,
		"":                         false,
	} {
		if got := (&Config{Issuer: issuer}).Secure(); got != want {
			t.Errorf("Secure(%q) = %v, want %v", issuer, got, want)
		}
	}
}

func TestLoadValidationErrors(t *testing.T) {
	cases := []struct {
		name, body, wantErr string
	}{
		// Spec: operation / Invalid issuer
		{"issuer without scheme", `{"issuer": "localhost:8080", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer relative", `{"issuer": "/idp", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer wrong scheme", `{"issuer": "ftp://idp.example.test", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer without host", `{"issuer": "http://", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer only slashes", `{"issuer": "https:///", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer unparsable", `{"issuer": "http://[::1", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		{"issuer control char", `{"issuer": "http://idp\u007f.test", ` + minimalAdmin + `}`, "issuer must be an absolute http(s) URL"},
		// Spec: operation / Missing admin
		{"no admin", `{}`, "admin.username and admin.password are required"},
		{"admin without username", `{"admin": {"password": "pw"}}`, "admin.username and admin.password are required"},
		{"admin without password", `{"admin": {"username": "admin"}}`, "admin.username and admin.password are required"},
		// Spec: operation / Invalid client or service provider
		{"client without id", `{` + minimalAdmin + `, "clients": [{"client_secret": "s"}]}`, "every client needs a client_id"},
		{"confidential client without secret", `{` + minimalAdmin + `, "clients": [{"client_id": "web"}]}`, `client "web": client_secret required for confidential clients`},
		{"second client invalid", `{` + minimalAdmin + `, "clients": [{"client_id": "spa", "public": true}, {"client_id": "api"}]}`, `client "api": client_secret required`},
		{"sp without entity id", `{` + minimalAdmin + `, "service_providers": [{"acs_urls": ["https://sp/acs"]}]}`, "every service provider needs entity_id and acs_urls"},
		{"sp without acs", `{` + minimalAdmin + `, "service_providers": [{"entity_id": "sp"}]}`, "every service provider needs entity_id and acs_urls"},
		{"sp with empty acs", `{` + minimalAdmin + `, "service_providers": [{"entity_id": "sp", "acs_urls": []}]}`, "every service provider needs entity_id and acs_urls"},

		// Spec: operation / Unknown field
		{"unknown top-level field", `{"isuer": "http://localhost", ` + minimalAdmin + `}`, `unknown field "isuer"`},
		{"unknown nested field", `{"admin": {"username": "a", "password": "p", "pasword": "x"}}`, `unknown field "pasword"`},
		{"unknown client field", `{` + minimalAdmin + `, "clients": [{"client_id": "spa", "public": true, "redirect_uri": "x"}]}`, `unknown field "redirect_uri"`},
		{"unknown tls field", `{"tls": {"selfsigned": true}, ` + minimalAdmin + `}`, `unknown field "selfsigned"`},

		// Spec: operation / Missing or malformed file
		{"not json", `issuer: http://localhost`, "invalid character"},
		{"empty file", ``, "EOF"},
		{"truncated", `{"admin": {"username": "a"`, "unexpected EOF"},
		{"wrong type", `{"listen": 8080, ` + minimalAdmin + `}`, "cannot unmarshal number"},
		{"top-level array", `[]`, "cannot unmarshal array"},

		// Spec: operation / Invalid duration
		{"duration as number", `{"tokens": {"session_ttl": 3600}, ` + minimalAdmin + `}`, `duration must be a string like "1h"`},
		{"duration unparsable", `{"tokens": {"access_token_ttl": "soon"}, ` + minimalAdmin + `}`, "invalid duration"},
		{"duration without unit", `{"tokens": {"id_token_ttl": "60"}, ` + minimalAdmin + `}`, "missing unit in duration"},
		{"duration empty", `{"tokens": {"refresh_token_ttl": ""}, ` + minimalAdmin + `}`, "invalid duration"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, tc.body)
			c, err := Load(path)
			if err == nil {
				t.Fatalf("accepted: %+v", c)
			}
			if c != nil {
				t.Errorf("config returned alongside error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not mention %q", err, tc.wantErr)
			}
			// Errors name the offending file.
			if !strings.HasPrefix(err.Error(), path+": ") {
				t.Errorf("error %q does not start with the file path", err)
			}
		})
	}
}

// Spec: operation / Missing or malformed file
func TestLoadMissingFile(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if c != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got %v, %v; want os.ErrNotExist", c, err)
	}
}

// Spec: operation / Public client without a secret
func TestLoadPublicClientNeedsNoSecret(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "spa", "public": true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Clients) != 1 || c.Clients[0].ClientID != "spa" || !c.Clients[0].Public || c.Clients[0].ClientSecret != "" {
		t.Errorf("clients: %+v", c.Clients)
	}
}

func TestDurationJSON(t *testing.T) {
	for in, want := range map[string]time.Duration{
		`"8h"`:      8 * time.Hour,
		`"15m"`:     15 * time.Minute,
		`"1h30m5s"`: time.Hour + 30*time.Minute + 5*time.Second,
		`"250ms"`:   250 * time.Millisecond,
		`"0"`:       0,
	} {
		var d Duration
		if err := json.Unmarshal([]byte(in), &d); err != nil || d.Duration != want {
			t.Errorf("unmarshal %s: %v, %v; want %v", in, d.Duration, err, want)
		}
	}
	for _, in := range []string{`3600`, `true`, `null1`, `{"d": "1h"}`, `["1h"]`, `"1 hour"`, `"h"`, `""`} {
		d := Duration{Duration: time.Second}
		if err := json.Unmarshal([]byte(in), &d); err == nil {
			t.Errorf("unmarshal %s: accepted as %v", in, d.Duration)
		} else if d.Duration != time.Second {
			t.Errorf("unmarshal %s: value changed to %v despite error", in, d.Duration)
		}
	}
	// A non-string reports the friendly hint and wraps the JSON error.
	var d Duration
	err := d.UnmarshalJSON([]byte(`42`))
	var typeErr *json.UnmarshalTypeError
	if err == nil || !strings.Contains(err.Error(), `duration must be a string like "1h"`) || !errors.As(err, &typeErr) {
		t.Errorf("number: %v", err)
	}

	// Marshalling writes a Go duration string that parses back to the same value.
	for _, v := range []time.Duration{0, 90 * time.Second, 8 * time.Hour, 36 * time.Hour} {
		b, err := json.Marshal(Duration{v})
		if err != nil {
			t.Fatal(err)
		}
		if want := `"` + v.String() + `"`; string(b) != want {
			t.Errorf("marshal %v: %s, want %s", v, b, want)
		}
		var back Duration
		if err := json.Unmarshal(b, &back); err != nil || back.Duration != v {
			t.Errorf("round trip %v: %v, %v", v, back.Duration, err)
		}
	}
	// Also as a struct field, by value and by pointer.
	b, err := json.Marshal(struct {
		A Duration  `json:"a"`
		B *Duration `json:"b"`
	}{Duration{time.Minute}, &Duration{time.Hour}})
	if err != nil || string(b) != `{"a":"1m0s","b":"1h0m0s"}` {
		t.Errorf("struct marshal: %s, %v", b, err)
	}
}

// A loaded configuration can be written back out and loaded again unchanged.
func TestConfigRoundTrip(t *testing.T) {
	c, err := Load(writeConfig(t, `{"issuer": "https://idp.example.test/", `+minimalAdmin+`,
		"tokens": {"session_ttl": "45m"},
		"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["https://app/cb"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Load(writeConfig(t, string(b)))
	if err != nil {
		t.Fatalf("reloading marshalled config: %v\n%s", err, b)
	}
	if !reflect.DeepEqual(c, c2) {
		t.Errorf("round trip changed the config:\n%+v\n%+v", c, c2)
	}
}

// The example shipped in the repository root must stay loadable.
// Spec: operation / Example configuration
func TestExampleConfigLoads(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.json")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("no example config: %v", err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Username == "" || c.Admin.Password == "" || c.Issuer == "" {
		t.Errorf("example config incomplete: %+v", c.Admin)
	}
}

func TestDeviceFlowDefaults(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.DeviceFlow.Enabled || c.DeviceFlow.Interval.Duration != 5*time.Second || c.DeviceFlow.CodeLifetime.Duration != 15*time.Minute {
		t.Errorf("device_flow defaults: %+v", c.DeviceFlow)
	}
	c, err = Load(writeConfig(t, `{`+minimalAdmin+`, "device_flow": {"enabled": true, "interval": "1s", "code_lifetime": "2s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.DeviceFlow.Enabled || c.DeviceFlow.Interval.Duration != time.Second || c.DeviceFlow.CodeLifetime.Duration != 2*time.Second {
		t.Errorf("device_flow values: %+v", c.DeviceFlow)
	}
}

// Spec: decoupled-flows / Invalid timing settings
func TestDeviceFlowInvalidTiming(t *testing.T) {
	for body, want := range map[string]string{
		`{"interval": "500ms"}`:                      "device_flow.interval",
		`{"interval": "0s"}`:                         "device_flow.interval",
		`{"interval": "5s", "code_lifetime": "5s"}`:  "device_flow.code_lifetime",
		`{"code_lifetime": "3s"}`:                    "device_flow.code_lifetime",
		`{"interval": "-1s", "code_lifetime": "1m"}`: "device_flow.interval",
	} {
		_, err := Load(writeConfig(t, `{`+minimalAdmin+`, "device_flow": `+body+`}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one naming %s", body, err, want)
		}
	}
}

// Spec: sessions-and-logout / Invalid URI (back-channel)
func TestBackchannelLogoutURI(t *testing.T) {
	client := func(extra string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]` + extra + `}]}`
	}
	c, err := Load(writeConfig(t, client(`, "backchannel_logout_uri": "http://app.test/bcl", "backchannel_logout_session_required": true`)))
	if err != nil {
		t.Fatal(err)
	}
	if cl := c.Clients[0]; cl.BackchannelLogoutURI != "http://app.test/bcl" || !cl.BackchannelLogoutSessionRequired {
		t.Fatalf("client: %+v", cl)
	}
	for _, bad := range []string{"/bcl", "ftp://app.test/bcl", "http://app.test/bcl#x", "http://", "https:///bcl"} {
		_, err := Load(writeConfig(t, client(`, "backchannel_logout_uri": "`+bad+`"`)))
		if err == nil || !strings.Contains(err.Error(), "backchannel_logout_uri") || !strings.Contains(err.Error(), `client "web"`) {
			t.Errorf("%s: error %v, want one naming the client and backchannel_logout_uri", bad, err)
		}
	}
}

// Spec: sessions-and-logout / Broken logout tokens
func TestLogoutFaultNames(t *testing.T) {
	for _, f := range []string{"logout_expired", "logout_wrong_audience", "logout_wrong_issuer", "logout_bad_signature", "logout_nonce"} {
		c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "web", "public": true, "fault": "`+f+`"}]}`))
		if err != nil || c.Clients[0].Fault != f {
			t.Errorf("fault %s: %v", f, err)
		}
	}
}

// Spec: oidc / Invalid scope name
func TestAPIScopes(t *testing.T) {
	client := func(extra string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "api-b", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]` + extra + `}]}`
	}
	c, err := Load(writeConfig(t, client(`, "api_scopes": ["read", "write"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Clients[0].APIScopes; len(got) != 2 || got[0] != "read" || got[1] != "write" {
		t.Fatalf("api_scopes: %v", got)
	}
	for _, bad := range []string{`[""]`, `["a b"]`, `["a/b"]`, `[".default"]`, `["read", "read"]`, `["a\tb"]`} {
		_, err := Load(writeConfig(t, client(`, "api_scopes": `+bad)))
		if err == nil || !strings.Contains(err.Error(), "api_scopes") || !strings.Contains(err.Error(), `client "api-b"`) {
			t.Errorf("%s: error %v, want one naming the client and api_scopes", bad, err)
		}
	}
}

// Spec: oidc / Public client refused
func TestTokenExchangeConfig(t *testing.T) {
	c, err := Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "api-a", "client_secret": "s", "redirect_uris": ["http://app.test/cb"], "token_exchange": true}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Clients[0].TokenExchange {
		t.Fatalf("token_exchange not read: %+v", c.Clients[0])
	}
	_, err = Load(writeConfig(t, `{`+minimalAdmin+`, "clients": [{"client_id": "spa", "public": true, "token_exchange": true}]}`))
	if err == nil || !strings.Contains(err.Error(), "token_exchange") || !strings.Contains(err.Error(), `client "spa"`) {
		t.Fatalf("public client with token_exchange: %v", err)
	}
}

// Spec: oidc / Invalid value
func TestImplicitSwitches(t *testing.T) {
	client := func(extra string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "spa", "public": true, "redirect_uris": ["http://spa.test/cb"]` + extra + `}]}`
	}
	c, err := Load(writeConfig(t, client(`, "implicit_id_token": true, "implicit_access_token": true`)))
	if err != nil {
		t.Fatal(err)
	}
	if cl := c.Clients[0]; !cl.ImplicitIDToken || !cl.ImplicitAccessToken {
		t.Fatalf("switches not read: %+v", cl)
	}
	for _, field := range []string{"implicit_access_token", "implicit_id_token"} {
		_, err := Load(writeConfig(t, client(`, "`+field+`": "yes"`)))
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s as a string: error %v, want one naming the field", field, err)
		}
	}
}
