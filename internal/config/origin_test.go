package config

import (
	"strings"
	"testing"
	"time"
)

func TestOriginNormalize(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{"http://localhost:5173", "http://localhost:5173"},
		{"http://localhost:5173/", "http://localhost:5173"},
		{"HTTPS://App.Test", "https://app.test"},
		{"https://app.test:443", "https://app.test"},
		{"http://app.test:80/", "http://app.test"},
		{"http://app.test:443", "http://app.test:443"},
		{"https://app.test:80", "https://app.test:80"},
		{"http://[::1]:3000", "http://[::1]:3000"},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080"},
	} {
		got, err := NormalizeOrigin(c.in)
		if err != nil || got != c.want {
			t.Errorf("NormalizeOrigin(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{
		"", "*", "null", "https://app.test/callback", "https://app.test?x=1", "https://app.test#x", "https://app.test/#",
		"https://user@app.test", "https://u:p@app.test", "ftp://files.test", "com.example.app:/cb", "app.test",
		"https://", "https://*.app.test", "//app.test", "https://app.test:", " https://app.test", "https://app.test:abc",
	} {
		if got, err := NormalizeOrigin(bad); err == nil {
			t.Errorf("NormalizeOrigin(%q) = %q, want an error", bad, got)
		}
	}
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"https://App.test:443/callback", "https://app.test", true},
		{"http://localhost:5173/cb.html?x=1#y", "http://localhost:5173", true},
		{"http://app.test:8080/", "http://app.test:8080", true},
		{"com.example.app:/cb", "", false},
		{"http://user@app.test/cb", "", false},
		{"/cb", "", false},
		{"urn:ietf:wg:oauth:2.0:oob", "", false},
	} {
		got, ok := RedirectOrigin(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("RedirectOrigin(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestCheckAllowedOrigins(t *testing.T) {
	t.Parallel()
	got, err := CheckAllowedOrigins([]string{"http://localhost:5173/", "HTTPS://App.test"}, false)
	if err != nil || strings.Join(got, " ") != "http://localhost:5173 https://app.test" {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := CheckAllowedOrigins([]string{"*"}, false); err == nil || !strings.Contains(err.Error(), "allow_any_origin") {
		t.Fatalf("* without allow_any_origin: %v", err)
	}
	if got, err := CheckAllowedOrigins([]string{"*"}, true); err != nil || len(got) != 1 || got[0] != "*" {
		t.Fatalf("* with allow_any_origin: %v, %v", got, err)
	}
	if _, err := CheckAllowedOrigins([]string{"https://app.test/callback"}, false); err == nil ||
		!strings.Contains(err.Error(), `"https://app.test/callback"`) || !strings.Contains(err.Error(), "scheme://host[:port]") {
		t.Fatalf("path: %v", err)
	}
}

func corsClient(extra string) string {
	return `{` + minimalAdmin + `, "clients": [{"client_id": "spa", "public": true, "redirect_uris": ["https://app.test/callback"]` + extra + `}]}`
}

// Spec: oauth-clients / Invalid allowed origin in the config file
func TestConfigAllowedOrigins(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, corsClient(`, "allowed_origins": ["http://localhost:5173/", "HTTPS://Web.test:443"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Clients[0].AllowedOrigins, " "); got != "http://localhost:5173 https://web.test" {
		t.Fatalf("allowed_origins %q, want them normalized", got)
	}
	for _, bad := range []struct{ value, words string }{
		{"https://app.test/callback", "scheme://host[:port]"},
		{"*", "allow_any_origin"},
		{"null", "scheme://host[:port]"},
		{"ftp://files.test", "scheme://host[:port]"},
	} {
		_, err := Load(writeConfig(t, corsClient(`, "allowed_origins": ["`+bad.value+`"]`)))
		if err == nil || !strings.Contains(err.Error(), `client "spa"`) || !strings.Contains(err.Error(), `"`+bad.value+`"`) ||
			!strings.Contains(err.Error(), bad.words) {
			t.Errorf("%s: error %v, want one naming client spa, the value and %q", bad.value, err, bad.words)
		}
	}
}

// Spec: oauth-clients / Allow any origin in the config file, admin form and registration
func TestConfigAllowAnyOrigin(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, corsClient(`, "allow_any_origin": true, "allowed_origins": ["*"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if cl := c.Clients[0]; !cl.AllowAnyOrigin || len(cl.AllowedOrigins) != 1 || cl.AllowedOrigins[0] != "*" {
		t.Fatalf("client: %+v", cl)
	}
	if c, err := Load(writeConfig(t, corsClient(""))); err != nil || c.Clients[0].AllowAnyOrigin {
		t.Fatalf("default: %+v %v", c, err)
	}
}

// Spec: oauth-clients / Configured, disabled and invalid cache times
func TestConfigCORSMaxAge(t *testing.T) {
	t.Parallel()
	load := func(extra string) (*Config, error) {
		return Load(writeConfig(t, `{`+minimalAdmin+extra+`}`))
	}
	c, err := load("")
	if err != nil || c.CORSMaxAge() != 600*time.Second {
		t.Fatalf("absent: %v %v", c.CORSMaxAge(), err)
	}
	for in, want := range map[string]time.Duration{"0s": 0, "1h": time.Hour, "10m": 10 * time.Minute, "24h": 24 * time.Hour} {
		c, err := load(`, "cors": {"max_age": "` + in + `"}`)
		if err != nil || c.CORSMaxAge() != want {
			t.Errorf("%s: %v %v, want %v", in, c.CORSMaxAge(), err, want)
		}
	}
	for _, bad := range []string{"25h", "-1s", "1.5s", "24h0m0.5s"} {
		_, err := load(`, "cors": {"max_age": "` + bad + `"}`)
		if err == nil || !strings.Contains(err.Error(), "cors.max_age") || !strings.Contains(err.Error(), "0 to 24h") {
			t.Errorf("%s: error %v, want one naming cors.max_age and the range 0 to 24h", bad, err)
		}
	}
}
