package server

import (
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Spec: oauth-clients / Wildcard origin matches one label
func TestCORSWildcardOrigin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, corsClients(func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].AllowedOrigins = []string{"https://*.preview.test"}
			}
		}
	}))
	for o, want := range map[string]bool{
		"https://pr-1.preview.test":      true,
		"https://a.b.preview.test":       false,
		"https://preview.test":           false,
		"http://pr-1.preview.test":       false,
		"https://pr-1.preview.test:8443": false,
	} {
		_, h, _ := e.spaExchange("/token", o)
		if got := h.Get("Access-Control-Allow-Origin") == o; got != want {
			t.Errorf("%s: allowed %v, want %v", o, got, want)
		}
	}
}

// Spec: oauth-clients / Wildcard web message origin
func TestAuth0WebMessageWildcardOrigin(t *testing.T) {
	t.Parallel()
	e := newWebMessage(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "spa" {
				c.Clients[i].RedirectURIs = []string{"https://pr-1.preview.test/cb"}
				c.Clients[i].AllowedOrigins = []string{"https://*.preview.test"}
			}
		}
	})
	b, _ := e.signIn("alice", "alice-pass")
	q := with(wmQuery("s1"), "redirect_uri", "https://pr-1.preview.test/cb")
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if o, _ := readWebMessage(t, res, body); o != "https://pr-1.preview.test" {
		t.Fatalf("target origin %q", o)
	}
}
