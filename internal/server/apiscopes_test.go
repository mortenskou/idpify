package server

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Tokens for APIs (openspec change token-exchange).

// withAPIs adds the clients the API tests use: api-a (confidential, may
// exchange tokens, exposes read), api-b (exposes read and write) and other
// (exposes nothing).
func withAPIs(c *config.Config) {
	c.Clients = append(c.Clients,
		config.ClientSeed{ClientID: "api-a", ClientSecret: "api-a-secret", RedirectURIs: []string{"http://api-a.test/cb"},
			APIScopes: []string{"read"}, TokenExchange: true},
		config.ClientSeed{ClientID: "api-b", ClientSecret: "api-b-secret", RedirectURIs: []string{"http://api-b.test/cb"},
			APIScopes: []string{"read", "write"}},
		config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}},
	)
}

func TestSeedAPIFields(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(withAPIs)
			a, err := e.srv.store.Client("api-a")
			if err != nil || !slices.Equal(a.APIScopes, []string{"read"}) || !a.TokenExchange {
				t.Fatalf("seeded api-a: %+v %v", a, err)
			}
			// A runtime edit survives a restart in create mode and is
			// replaced in overwrite mode.
			a.APIScopes, a.TokenExchange = []string{"edited"}, false
			if err := e.srv.store.PutClient(a, false); err != nil {
				t.Fatal(err)
			}
			e = start(withAPIs)
			a, _ = e.srv.store.Client("api-a")
			want, wantTX := []string{"edited"}, false
			if mode == config.SeedOverwrite {
				want, wantTX = []string{"read"}, true
			}
			if !slices.Equal(a.APIScopes, want) || a.TokenExchange != wantTX {
				t.Fatalf("after restart in %s mode: %v %v", mode, a.APIScopes, a.TokenExchange)
			}
		})
	}
}

// Spec: oidc / API configured
func TestAPIConfigured(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	a, _ := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/clients/api-b")
	if res.StatusCode != 200 || !strings.Contains(body, `name="api_scopes" value="read, write"`) {
		t.Fatalf("client page: %d\n%s", res.StatusCode, body)
	}
	if _, body := a.get("/admin/clients/api-a"); !strings.Contains(body, `name="token_exchange" checked`) {
		t.Fatalf("api-a page does not show token exchange on:\n%s", body)
	}
}

// Spec: oidc / Invalid scope name
// Spec: oidc / Public client refused
func TestAPIAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	base := func(kv ...string) url.Values {
		return with(url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}}, kv...)
	}
	for _, bad := range []string{"a b", "a/b", ".default", "read, read"} {
		res, body := a.post("/admin/clients/web", base("api_scopes", bad))
		wantStatus(t, "admin form "+bad, res, body, 400, "API scope")
		res, body = a.post("/admin/clients/new", base("api_scopes", bad, "client_id", "new-client"))
		wantStatus(t, "admin new "+bad, res, body, 400, "API scope")
	}
	res, body := a.post("/admin/clients/web", base("public", "on", "token_exchange", "on"))
	wantStatus(t, "public client exchanging", res, body, 400, "exchange")
	if c, _ := e.srv.store.Client("web"); len(c.APIScopes) != 0 || c.TokenExchange || c.Public {
		t.Fatalf("invalid form saved: %+v", c)
	}
	if _, err := e.srv.store.Client("new-client"); err == nil {
		t.Fatal("client with invalid API scopes created")
	}
	// Valid values are saved.
	res, _ = a.post("/admin/clients/web", base("api_scopes", "read,\nwrite", "token_exchange", "on"))
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); !slices.Equal(c.APIScopes, []string{"read", "write"}) || !c.TokenExchange {
		t.Fatalf("saved: %+v", c)
	}
}

func TestResolveScope(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPIs(c)
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api.x", ClientSecret: "s", RedirectURIs: []string{"http://x.test/cb"}, APIScopes: []string{"a"}})
	})
	for _, tc := range []struct {
		scope, api string
		names      []string
		err        bool
	}{
		{scope: ""},
		{scope: "openid profile email"},
		{scope: "openid api://api-b/read", api: "api-b", names: []string{"read"}},
		{scope: "api-b/write", api: "api-b", names: []string{"write"}},
		{scope: "api-b/.default", api: "api-b", names: []string{"read", "write"}},
		{scope: "api://api-b/.default offline_access", api: "api-b", names: []string{"read", "write"}},
		// Configured order, each name once.
		{scope: "api://api-b/write api-b/read api://api-b/write", api: "api-b", names: []string{"read", "write"}},
		{scope: "openid profile email groups offline_access api://api.x/a", api: "api.x", names: []string{"a"}},
		// Mistakes.
		{scope: "openid api://api-b/delete", err: true},
		{scope: "api-b/Read", err: true},
		{scope: "api-a/.default api-b/.default", err: true},
		{scope: "openid api://api-b/read custom", err: true},
		{scope: "api://api-b/read api://other/read", err: true},
		{scope: "api://api-b/read https://graph.microsoft.com/User.Read", err: true},
		// Not an API: clients without API scopes, unknown clients and URLs.
		{scope: "openid api://other/read"},
		{scope: "other/.default"},
		{scope: "api://nobody/read"},
		{scope: "https://graph.microsoft.com/User.Read"},
		{scope: "https://api-b/read"},
		{scope: "api://api-b"},
		{scope: "api-b"},
		{scope: "api://api-b/"},
		{scope: "/read"},
		{scope: "api://api-b/read/x"},
	} {
		target, oerr := e.srv.resolveScope(tc.scope)
		switch {
		case tc.err:
			if oerr == nil || oerr.code != "invalid_scope" || oerr.status != 400 {
				t.Errorf("%q: got %v %v, want invalid_scope", tc.scope, target, oerr)
			}
		case oerr != nil:
			t.Errorf("%q: unexpected error %v", tc.scope, oerr)
		case tc.api == "":
			if target != nil {
				t.Errorf("%q: resolved to %s %v, want no API", tc.scope, target.Client.ID, target.Names)
			}
		case target == nil || target.Client.ID != tc.api || !slices.Equal(target.Names, tc.names):
			t.Errorf("%q: got %+v, want %s %v", tc.scope, target, tc.api, tc.names)
		}
	}
}

// apiTestToken asks the test API for tokens for client and user.
func (e *env) apiTestToken(client, user, scope string) map[string]any {
	e.t.Helper()
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "`+client+`", "username": "`+user+`", "scope": "`+scope+`"}`)
	out := map[string]any{}
	json.Unmarshal([]byte(raw), &out)
	if st != 200 {
		e.t.Fatalf("test token for %s/%s %q: %d %s", client, user, scope, st, raw)
	}
	return out
}

// Spec: oidc / Code flow for an API
// Spec: oidc / Access token for an API
func TestCodeFlowForAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	_, tok := e.codeFlow("/authorize", "/token", "openid api://api-b/read")
	if tok["scope"] != "openid api://api-b/read" {
		t.Fatalf("response scope %v", tok["scope"])
	}
	at := e.idClaims(tok["access_token"].(string))
	if at["aud"] != "api-b" || at["client_id"] != "web" || at["scope"] != "read" || at["sub"] != e.user("alice").ID {
		t.Fatalf("access token %v", at)
	}
	if id := e.idClaims(tok["id_token"].(string)); id["aud"] != "web" {
		t.Fatalf("ID token aud %v", id["aud"])
	}
	// The IdP's own endpoints still accept it.
	if st, _ := e.userinfo(tok["access_token"].(string)); st != 200 {
		t.Fatalf("userinfo: %d", st)
	}
}

// Spec: oidc / Default scope
func TestDefaultScopeForAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	st, tok := e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"api-b/.default"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	at := e.idClaims(tok["access_token"].(string))
	if at["aud"] != "api-b" || at["scope"] != "read write" || at["client_id"] != "web" || at["sub"] != "web" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Refresh keeps the API
func TestRefreshKeepsAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	_, tok := e.codeFlow("/authorize", "/token", "openid offline_access api://api-b/read")
	st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read" {
		t.Fatalf("refreshed access token %v", at)
	}
}

// Spec: oidc / Test API token for an API
func TestTestAPITokenForAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); withAPIs(c) })
	tok := e.apiTestToken("web", "alice", "openid api://api-b/read")
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "api-b" || at["sub"] != e.user("alice").ID || at["scope"] != "read" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Scope naming a client without an API
func TestScopeNamingClientWithoutAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	_, tok := e.codeFlow("/authorize", "/token", "openid api://other/read")
	if at := e.idClaims(tok["access_token"].(string)); at["aud"] != "web" || at["scope"] != "openid api://other/read" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Unknown scope of an API
func TestUnknownScopeOfAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	b := e.browser()
	res, _ := b.get("/authorize?" + with(webQuery, "scope", "openid api://api-b/delete", "state", "s1").Encode())
	cb := callbackParams(t, res)
	if cb.Get("error") != "invalid_scope" || cb.Get("state") != "s1" || cb.Get("iss") != e.ts.URL {
		t.Fatalf("callback %v", cb)
	}
	if !strings.HasPrefix(res.Header.Get("Location"), "http://app.test/cb?") {
		t.Fatalf("redirected to %s", res.Header.Get("Location"))
	}
	// With form_post the error is posted, too.
	res, body := b.get("/authorize?" + with(webQuery, "scope", "api://api-b/delete", "state", "s2", "response_mode", "form_post").Encode())
	if res.StatusCode != 200 || !strings.Contains(body, `name="error" value="invalid_scope"`) || !strings.Contains(body, `name="state" value="s2"`) {
		t.Fatalf("form_post: %d %s", res.StatusCode, body)
	}
}

// Spec: oidc / Two APIs
func TestTwoAPIs(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPIs)
	st, out := e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"api-a/.default api-b/.default"}}, "web", "web-secret")
	wantOAuthError(t, "two APIs", st, out, 400, "invalid_scope")
	if _, has := out["access_token"]; has {
		t.Fatal("access token issued")
	}
}

// Spec: oidc / API scope with another scope
func TestAPIScopeWithAnotherScope(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withAPIs(c); c.TestMode.PasswordGrant = true })
	form := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}}
	st, out := e.token(with(form, "scope", "openid api://api-b/read custom"), "web", "web-secret")
	wantOAuthError(t, "API scope with custom", st, out, 400, "invalid_scope")
	// The same grant with only OIDC scopes next to the API scope works.
	if st, out := e.token(with(form, "scope", "openid api://api-b/read"), "web", "web-secret"); st != 200 {
		t.Fatalf("password grant: %d %v", st, out)
	}
}

// Spec: oidc / Scope the API does not expose
func TestScopeAPIDoesNotExpose(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPIs(c)
		withAPI(c)
		c.Clients[len(c.Clients)-2].APIScopes = []string{"read"} // api-b exposes only read
	})
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "openid api://api-b/write"}`)
	out := map[string]any{}
	json.Unmarshal([]byte(raw), &out)
	wantOAuthError(t, "test token", st, out, 400, "invalid_scope")
	st, out = e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"openid api://api-b/write"}}, "web", "web-secret")
	wantOAuthError(t, "client credentials", st, out, 400, "invalid_scope")
	if _, has := out["access_token"]; has {
		t.Fatal("access token issued")
	}
}
