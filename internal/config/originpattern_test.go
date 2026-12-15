package config

import (
	"strings"
	"testing"
)

func TestOriginMatches(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		entry, origin string
		want          bool
	}{
		{"https://*.preview.test", "https://pr-1.preview.test", true},
		{"https://*.preview.test", "https://a.b.preview.test", false},
		{"https://*.preview.test", "https://preview.test", false},
		{"https://*.preview.test", "https://.preview.test", false},
		{"https://*.preview.test", "http://pr-1.preview.test", false},
		{"https://*.preview.test", "https://pr-1.preview.test:8443", false},
		{"https://*.preview.test:8443", "https://pr-1.preview.test:8443", true},
		{"https://*.preview.test", "https://pr-1.preview.test.evil.test", false},
		{"https://*.preview.test", "https://evil.test/.preview.test", false},
		{"https://*.preview.test", "https://a:b.preview.test", false},
		{"https://pr-*-app.preview.test", "https://pr-7-app.preview.test", true},
		{"https://pr-*-app.preview.test", "https://pr--app.preview.test", false},
		{"https://pr-*-app.preview.test", "https://xpr-7-app.preview.test", false},
		{"https://app.test", "https://app.test", true},
		{"https://app.test", "https://x.app.test", false},
	} {
		if got := OriginMatches(c.entry, c.origin); got != c.want {
			t.Errorf("OriginMatches(%q, %q) = %v, want %v", c.entry, c.origin, got, c.want)
		}
	}
}

// Spec: oauth-clients / Invalid wildcard origins
func TestConfigWildcardOrigins(t *testing.T) {
	t.Parallel()
	c, err := Load(writeConfig(t, corsClient(`, "allowed_origins": ["HTTPS://*.Preview.test:443", "http://pr-*.preview.test:8080"]`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Clients[0].AllowedOrigins, " "); got != "https://*.preview.test http://pr-*.preview.test:8080" {
		t.Fatalf("normalized: %s", got)
	}
	for _, bad := range []string{"https://*.test", "https://a.*.preview.test", "https://*.*.preview.test", "https://*.0.0.1",
		"https://*", "https://x*y*.preview.test", "https://*.preview.test/path", "*.preview.test"} {
		_, err := Load(writeConfig(t, corsClient(`, "allowed_origins": ["`+bad+`"]`)))
		if err == nil || !strings.Contains(err.Error(), `client "spa"`) || !strings.Contains(err.Error(), `"`+bad+`"`) {
			t.Errorf("%s: error %v", bad, err)
		}
	}
}
