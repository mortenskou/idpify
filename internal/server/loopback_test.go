package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Loopback redirect URIs (openspec change loopback-redirect-ports).

func TestRedirectMatchesLoopback(t *testing.T) {
	t.Parallel()
	reg := []string{"http://127.0.0.1/callback", "http://[::1]:8080/callback", "http://localhost/cb", "http://app.test/cb", "http://127.0.0.1:9000/q?x=1"}
	cases := []struct {
		uri               string
		rfc, entra, exact bool
		keycloak          bool // only a registered URI without a port, localhost included
	}{
		// Exact matches work under every rule.
		{"http://127.0.0.1/callback", true, true, true, true},
		{"http://app.test/cb", true, true, true, true},
		{"http://localhost/cb", true, true, true, true},
		// Another port, or none, on a loopback IP address.
		{"http://127.0.0.1:53817/callback", true, true, false, true},
		{"http://[::1]:61000/callback", true, true, false, false},
		{"http://[::1]/callback", true, true, false, false},
		{"http://127.0.0.1:9001/q?x=1", true, true, false, false},
		// localhost: Entra ignores its port, Keycloak for a URI registered without one.
		{"http://localhost:53817/cb", false, true, false, true},
		// Never a host that is not loopback.
		{"http://app.test:8080/cb", false, false, false, false},
		// Anything but the port must match.
		{"http://127.0.0.1:53817/other", false, false, false, false},
		{"http://127.0.0.1:53817/callback?x=1", false, false, false, false},
		{"http://127.0.0.1:53817/callback?", false, false, false, false},
		{"http://127.0.0.1:9001/q?x=2", false, false, false, false},
		{"http://127.0.0.1:9001/q", false, false, false, false},
		{"https://127.0.0.1:53817/callback", false, false, false, false},
		{"HTTP://127.0.0.1:53817/callback", false, false, false, false},
		{"http://127.0.0.2:53817/callback", false, false, false, false},
		{"http://localhost:53817/callback", false, false, false, false},
		{"http://evil@127.0.0.1:53817/callback", false, false, false, false},
		{"http://127.0.0.1:53817/callback#f", false, false, false, false},
		{"http://127.0.0.1:53817/callback#", false, false, false, false},
		{"http://127.0.0.1:x/callback", false, false, false, false},
		{"http://127.0.0.1:/callback", false, false, false, false},
		{"http://127.0.0.1:53817/%63allback", false, false, false, false},
		{"http://127.0.0.1:53817/callback/", false, false, false, false},
		{"", false, false, false, false},
	}
	for _, c := range cases {
		for _, r := range []struct {
			rule loopbackRule
			want bool
		}{{loopbackRFC, c.rfc}, {loopbackWithLocalhost, c.entra}, {loopbackExact, c.exact}, {loopbackPortless, c.keycloak}} {
			if got := redirectMatches(reg, c.uri, r.rule); got != r.want {
				t.Errorf("redirectMatches(%q, rule %d) = %v, want %v", c.uri, r.rule, got, r.want)
			}
		}
	}
	// A registered loopback URI with odd parts relaxes nothing.
	for _, odd := range []string{"http://u@127.0.0.1/cb", "http://127.0.0.1/cb#f", "https://127.0.0.1/cb"} {
		if redirectMatches([]string{odd}, "http://127.0.0.1:5000/cb", loopbackRFC) {
			t.Errorf("registered %q matched another port", odd)
		}
	}
}

// withCLI adds the client cli with loopback redirect URIs.
func withCLI(uris ...string) func(*config.Config) {
	return func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "cli", ClientSecret: "cli-secret", Name: "cli", RedirectURIs: uris})
	}
}

func cliQuery(redirect string) url.Values {
	return url.Values{"client_id": {"cli"}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}}
}

// loopbackSignIn signs alice in through path with redirect and returns the
// final answer.
func (e *env) loopbackSignIn(path, client, redirect string) (*http.Response, string) {
	e.t.Helper()
	b := e.browser()
	q := cliQuery(redirect)
	q.Set("client_id", client)
	res, body := b.follow(b.get(path + "?" + q.Encode()))
	if res.StatusCode != 200 {
		return res, body
	}
	return b.follow(b.password(body, "alice", "alice-pass"))
}

// wantLoopbackCode checks that res redirects to exactly redirect with a code
// and returns the code.
func wantLoopbackCode(t *testing.T, res *http.Response, redirect string) string {
	t.Helper()
	cb := callbackParams(t, res)
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, redirect+"?") || cb.Get("code") == "" {
		t.Fatalf("redirected to %q, want %s with a code", loc, redirect)
	}
	return cb.Get("code")
}

func TestLoopbackRedirectAnyPort(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCLI("http://127.0.0.1/callback", "http://[::1]:8080/callback"))
	for _, ru := range []string{"http://127.0.0.1:53817/callback", "http://[::1]:61000/callback"} {
		res, _ := e.loopbackSignIn("/authorize", "cli", ru)
		code := wantLoopbackCode(t, res, ru)
		// Spec: oidc / Loopback redirect URI with another port
		st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {ru}}, "cli", "cli-secret")
		if st != 200 || tok["access_token"] == nil {
			t.Fatalf("token for %s: %d %v", ru, st, tok)
		}
	}

	res, _ := e.loopbackSignIn("/authorize", "cli", "http://127.0.0.1:53817/callback")
	code := wantLoopbackCode(t, res, "http://127.0.0.1:53817/callback")
	st, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://127.0.0.1:53818/callback"}}, "cli", "cli-secret")
	// Spec: oidc / Token request with another loopback port
	wantOAuthError(t, "token with another port", st, out, 400, "invalid_grant")
}

func TestLoopbackRedirectRefusals(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCLI("http://127.0.0.1/callback"))
	b := e.browser()
	for _, ru := range []string{"http://127.0.0.1:53817/other", "http://127.0.0.1:53817/callback?x=1", "https://127.0.0.1:53817/callback",
		"http://127.0.0.2:53817/callback", "http://localhost:53817/callback", "http://evil@127.0.0.1:53817/callback", "http://127.0.0.1:53817/callback#f"} {
		res, body := b.get("/authorize?" + cliQuery(ru).Encode())
		// Spec: oidc / Loopback redirect URI differing in more than the port
		wantStatus(t, ru, res, body, 400, "Invalid redirect_uri")
		if res.Header.Get("Location") != "" {
			t.Fatalf("%s: redirected to %s", ru, res.Header.Get("Location"))
		}
	}

	e = newEnvCfg(t, withCLI("http://localhost:8080/callback"))
	b = e.browser()
	res, body := b.get("/authorize?" + cliQuery("http://localhost:9090/callback").Encode())
	// Spec: oidc / Localhost redirect URI needs its port
	wantStatus(t, "localhost with another port", res, body, 400, "Invalid redirect_uri")
}

func TestLoopbackRedirectRemovedWhileWaiting(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCLI("http://127.0.0.1/callback", "http://app.test/cli"))
	b, flow := e.startLogin("/authorize?" + cliQuery("http://127.0.0.1:53817/callback").Encode())
	c, err := e.srv.store.Client("cli")
	if err != nil {
		t.Fatal(err)
	}
	c.RedirectURIs = []string{"http://app.test/cli"}
	if err := e.srv.store.PutClient(c, false); err != nil {
		t.Fatal(err)
	}
	res, body := b.follow(b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}))
	// Spec: oidc / Loopback redirect URI removed while the request waited
	wantStatus(t, "sign-in after the loopback URI was removed", res, body, 400, "no longer registered")
	n := 0
	e.srv.codes.each(func(_ string, g *codeGrant) {
		if g.ClientID == "cli" {
			n++
		}
	})
	if n != 0 {
		t.Fatalf("%d codes stored", n)
	}
}

// loopbackProfile is a server with the given profile block (and mutate)
// and the client cli registered with uris.
func loopbackProfile(t *testing.T, block string, mutate func(*config.Config), uris ...string) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		if mutate != nil {
			mutate(c)
		}
		withCLI(uris...)(c)
	})
}

func TestLoopbackRedirectProfiles(t *testing.T) {
	t.Parallel()
	entra := loopbackProfile(t, `"emulate": {"profile": "entra", "entra": {"tenant_id": "`+tenant+`"}},`, nil, "http://localhost/callback")
	entraAuthorize := "/" + tenant + "/oauth2/v2.0/authorize"
	res, _ := entra.loopbackSignIn(entraAuthorize, "cli", "http://localhost:53817/callback")
	// Spec: emulation-profiles / Entra ignores the localhost port
	wantLoopbackCode(t, res, "http://localhost:53817/callback")
	res, body := entra.browser().get(entraAuthorize + "?" + cliQuery("http://localhost:53817/other").Encode())
	// Spec: emulation-profiles / Entra keeps the rest of a localhost URI exact
	wantStatus(t, "Entra, another path", res, body, 400, "Invalid redirect_uri")

	google := loopbackProfile(t, googleBlock, nil, "http://127.0.0.1/callback")
	res, _ = google.loopbackSignIn("/o/oauth2/v2/auth", "cli", "http://127.0.0.1:53817/callback")
	// Spec: emulation-profiles / Google accepts any loopback port
	wantLoopbackCode(t, res, "http://127.0.0.1:53817/callback")

	for _, p := range []struct{ name, block, path string }{
		{"Okta", oktaBlock, oktaDefault + "/v1/authorize"},
		{"Auth0", auth0Block, "/authorize"},
		{"Cognito", cognitoBlock, "/oauth2/authorize"},
	} {
		e := loopbackProfile(t, p.block, nil, "http://127.0.0.1:8080/callback")
		res, body := e.browser().get(p.path + "?" + cliQuery("http://127.0.0.1:53817/callback").Encode())
		// Spec: emulation-profiles / Okta, Auth0 and Cognito need the registered port
		wantStatus(t, p.name+", another port", res, body, 400, "Invalid redirect_uri")
		res, body = e.browser().follow(e.browser().get(p.path + "?" + cliQuery("http://127.0.0.1:8080/callback").Encode()))
		if res.StatusCode != 200 || !reFlow.MatchString(body) {
			t.Fatalf("%s, registered port: %d", p.name, res.StatusCode)
		}
	}

	kc := loopbackProfile(t, keycloakBlock, nil, "http://localhost/callback", "http://127.0.0.1:8080/callback")
	res, _ = kc.loopbackSignIn(kcOIDC+"/auth", "cli", "http://localhost:53817/callback")
	// Spec: emulation-profiles / Keycloak ignores the port of a loopback URI registered without one
	wantLoopbackCode(t, res, "http://localhost:53817/callback")
	res, body = kc.browser().get(kcOIDC + "/auth?" + cliQuery("http://127.0.0.1:53817/callback").Encode())
	wantStatus(t, "Keycloak, a URI registered with a port", res, body, 400, "Invalid redirect_uri")

	okta := loopbackProfile(t, oktaBlock, nil, "http://127.0.0.1/callback")
	res, body = okta.browser().follow(okta.browser().get("/authorize?" + cliQuery("http://127.0.0.1:53817/callback").Encode()))
	// Spec: emulation-profiles / IdPify's own path keeps its rule under an exact-port profile
	if res.StatusCode != 200 || !reFlow.MatchString(body) {
		t.Fatalf("Okta, IdPify's /authorize: %d", res.StatusCode)
	}
}
