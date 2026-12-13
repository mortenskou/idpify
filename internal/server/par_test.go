package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Pushed authorization requests (RFC 9126), openspec change
// pushed-authorization-requests.

// requirePAR makes the client web require pushed authorization requests.
func requirePAR(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "web" {
			c.Clients[i].RequirePushedAuthorizationRequests = true
		}
	}
}

func TestSeedRequirePAR(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			start := restarts(t, mode)
			e := start(requirePAR)
			c, err := e.srv.store.Client("web")
			if err != nil || !c.RequirePushedAuthorizationRequests {
				t.Fatalf("seeded web: %+v %v", c, err)
			}
			// A runtime edit survives a restart in create mode and is
			// replaced in overwrite mode.
			c.RequirePushedAuthorizationRequests = false
			if err := e.srv.store.PutClient(c, false); err != nil {
				t.Fatal(err)
			}
			e = start(requirePAR)
			c, _ = e.srv.store.Client("web")
			if c.RequirePushedAuthorizationRequests != (mode == config.SeedOverwrite) {
				t.Fatalf("after restart in %s mode: %+v", mode, c)
			}
		})
	}
}

// webPush is a valid pushed code request for the client web.
var webPush = url.Values{"response_type": {"code"}, "redirect_uri": {"http://app.test/cb"}, "scope": {"openid"}, "state": {"p1"}, "nonce": {"n1"}}

// push posts a pushed authorization request to /par, authenticated with
// HTTP Basic when user is set.
func (e *env) push(form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt("/par", form, user, pass)
}

// pushed pushes the request for web and returns its request_uri.
func (e *env) pushed(form url.Values) string {
	e.t.Helper()
	st, out := e.push(form, "web", "web-secret")
	uri, _ := out["request_uri"].(string)
	if st != 201 || uri == "" {
		e.t.Fatalf("push: %d %v", st, out)
	}
	return uri
}

// Spec: oauth-clients / Request pushed
func TestPARRequestPushed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, out := e.push(webPush, "web", "web-secret")
	uri, _ := out["request_uri"].(string)
	if st != 201 || !strings.HasPrefix(uri, "urn:ietf:params:oauth:request_uri:") || out["expires_in"] != float64(60) {
		t.Fatalf("push: %d %v", st, out)
	}
	// The secret in the body works too, and each push gets its own URI.
	st, out = e.push(with(webPush, "client_id", "web", "client_secret", "web-secret"), "", "")
	if st != 201 || out["request_uri"] == uri || len(strings.TrimPrefix(out["request_uri"].(string), "urn:ietf:params:oauth:request_uri:")) < 32 {
		t.Fatalf("second push: %d %v", st, out)
	}
}

// Spec: oauth-clients / Unauthenticated push
func TestPARUnauthenticatedPush(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, c := range []struct{ name, user, pass string }{
		{"wrong secret", "web", "wrong"},
		{"no secret", "web", ""},
		{"unknown client", "nobody", "x"},
	} {
		form := webPush
		if c.user != "" && c.pass == "" {
			form = with(webPush, "client_id", c.user)
		}
		st, out := e.push(form, c.user, c.pass)
		wantOAuthError(t, c.name, st, out, 401, "invalid_client")
		if out["request_uri"] != nil {
			t.Fatalf("%s: request_uri issued", c.name)
		}
	}
	n := 0
	e.srv.pushed.each(func(string, *pushedRequest) { n++ })
	if n != 0 {
		t.Fatalf("%d pushed requests stored", n)
	}
}

// Spec: oauth-clients / Discovery lists the endpoint
func TestPARDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.discovery("/.well-known/openid-configuration")
	if d["pushed_authorization_request_endpoint"] != e.ts.URL+"/par" || d["require_pushed_authorization_requests"] != false {
		t.Fatalf("discovery: %v %v", d["pushed_authorization_request_endpoint"], d["require_pushed_authorization_requests"])
	}
}

// Spec: oauth-clients / Invalid pushed parameters
func TestPARInvalidPushedParameters(t *testing.T) {
	t.Parallel()
	other := rsaKey("other")
	other.kid = "k1"
	e := newEnvCfg(t, func(c *config.Config) { c.Clients[0].JWKS = jwksOf(rsaKey("k1")) })
	n := 0
	for _, c := range []struct {
		name, code string
		form       url.Values
	}{
		{"unregistered redirect_uri", "invalid_request", with(webPush, "redirect_uri", "http://evil.test/cb")},
		{"response_type=token", "unsupported_response_type", with(webPush, "response_type", "token")},
		{"implicit not allowed", "unauthorized_client", with(webPush, "response_type", "id_token")},
		{"request_uri", "invalid_request", with(webPush, "request_uri", requestURIPrefix+"abc")},
		{"request signed with an unknown key", "invalid_request_object",
			url.Values{"request": {other.signJWT("RS256", nil, e.requestClaims("web", "redirect_uri", "http://app.test/cb"))}}},
		{"client_id of another client", "invalid_request", with(webPush, "client_id", "spa")},
	} {
		st, out := e.push(c.form, "web", "web-secret")
		wantOAuthError(t, c.name, st, out, 400, c.code)
		if out["request_uri"] != nil {
			t.Fatalf("%s: request_uri issued", c.name)
		}
	}
	// A public client authenticates with its client_id alone, and needs PKCE.
	spa := url.Values{"client_id": {"spa"}, "response_type": {"code"}, "redirect_uri": {"http://spa.test/cb"}, "scope": {"openid"}}
	st, out := e.push(spa, "", "")
	wantOAuthError(t, "spa without code_challenge", st, out, 400, "invalid_request")
	if st, out := e.push(with(spa, "code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256"), "", ""); st != 201 {
		t.Fatalf("spa with code_challenge: %d %v", st, out)
	}
	e.srv.pushed.each(func(string, *pushedRequest) { n++ })
	if n != 1 {
		t.Fatalf("%d pushed requests stored, want 1", n)
	}
}

// Spec: oauth-clients / Request object pushed
func TestPARRequestObjectPushed(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, keyClient("api", k))
	form := withAssertion(url.Values{"request": {e.requestObject(k, "api")}}, e.assertion(k, "api", "aud", e.ts.URL+"/par"))
	st, out := e.push(form, "", "")
	uri, _ := out["request_uri"].(string)
	if st != 201 || !strings.HasPrefix(uri, requestURIPrefix) {
		t.Fatalf("push with a request object: %d %v", st, out)
	}
	p, _ := e.srv.pushed.get(uri)
	if p.ClientID != "api" || !p.SignedObject || p.Params.Get("state") != "in" || p.Params.Has("request") {
		t.Fatalf("stored %+v", p)
	}
	// The issuer is an accepted audience too; another endpoint's URL is not.
	if st, out := e.push(withAssertion(url.Values{"request": {e.requestObject(k, "api")}}, e.assertion(k, "api")), "", ""); st != 201 {
		t.Fatalf("aud issuer: %d %v", st, out)
	}
	st, out = e.push(withAssertion(url.Values{"request": {e.requestObject(k, "api")}}, e.assertion(k, "api", "aud", e.ts.URL+"/userinfo")), "", "")
	wantOAuthError(t, "aud userinfo", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / Pushed request completed
func TestPARPushedRequestCompleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uri := e.pushed(webPush)
	b := e.browser()
	res, body := b.follow(b.get("/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {uri}}.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="flow"`) {
		t.Fatalf("expected the sign-in page: %d\n%s", res.StatusCode, body)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	cb := callbackParams(t, res)
	if !strings.HasPrefix(res.Header.Get("Location"), "http://app.test/cb?") || cb.Get("code") == "" || cb.Get("state") != "p1" {
		t.Fatalf("callback %s", res.Header.Get("Location"))
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["nonce"] != "n1" {
		t.Fatalf("id token nonce %v", c["nonce"])
	}
}

// Spec: oauth-clients / Outer parameters ignored (PAR)
func TestPAROuterParametersIgnored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uri := e.pushed(webPush)
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "request_uri": {uri}, "state": {"out"}, "scope": {"openid email"}, "nonce": {"outer"},
		"response_type": {"code"}, "redirect_uri": {"http://app.test/cb"}}
	res, _ := b.follow(b.get("/authorize?" + q.Encode()))
	cb := callbackParams(t, res)
	if cb.Get("state") != "p1" || cb.Get("code") == "" {
		t.Fatalf("callback %v", cb)
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || tok["scope"] != "openid" {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["nonce"] != "n1" || c["email"] != nil {
		t.Fatalf("id token %v", c)
	}
}

// useRequestURI sends a request_uri to /authorize for the client in a
// fresh browser and checks that the client hears invalid_request_uri at
// its redirect URI, with no sign-in page first.
func (e *env) wantRequestURIRefused(what, clientID, redirectURI, uri string) {
	e.t.Helper()
	res, _ := e.browser().get("/authorize?" + url.Values{"client_id": {clientID}, "request_uri": {uri}}.Encode())
	wantObjectRefused(e.t, what, res, redirectURI, "invalid_request_uri")
}

// Spec: oauth-clients / Used twice
func TestPARUsedTwice(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uri := e.pushed(webPush)
	b, _ := e.signIn("alice", "alice-pass")
	if b.code(url.Values{"client_id": {"web"}, "request_uri": {uri}}) == "" {
		t.Fatal("no code")
	}
	e.wantRequestURIRefused("second use", "web", "http://app.test/cb", uri)
	// Also when the first use stopped at the sign-in page.
	uri = e.pushed(webPush)
	b = e.browser()
	b.follow(b.get("/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {uri}}.Encode()))
	e.wantRequestURIRefused("second use after the sign-in page", "web", "http://app.test/cb", uri)
}

// Spec: oauth-clients / Expired
func TestPARExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uri := e.pushed(webPush)
	e.srv.pushed.mu.Lock()
	left := time.Until(e.srv.pushed.m[uri].exp)
	e.srv.pushed.mu.Unlock()
	if left > time.Minute || left < 50*time.Second {
		t.Fatalf("request_uri lifetime %v, want 60 seconds", left)
	}
	p, _ := e.srv.pushed.get(uri)
	e.srv.pushed.put(uri, p, -time.Second) // as if the minute had passed
	e.wantRequestURIRefused("expired", "web", "http://app.test/cb", uri)
}

// Spec: oauth-clients / Another client's request_uri
func TestPARAnotherClientsRequestURI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api", ClientSecret: "api-secret", RedirectURIs: []string{"http://api.test/cb"}})
	})
	uri := e.pushed(webPush)
	e.wantRequestURIRefused("api with web's request_uri", "api", "http://api.test/cb", uri)
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {uri}}.Encode()))
	if cb := callbackParams(t, res); cb.Get("code") == "" || cb.Get("state") != "p1" {
		t.Fatalf("web after api tried its request_uri: %v", cb)
	}
}

// Spec: oauth-clients / Unknown request_uri without a redirect URI
func TestPARUnknownRequestURIWithoutRedirectURI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients[0].RedirectURIs = []string{"http://app.test/cb", "http://app.test/cb2"}
	})
	res, body := e.browser().get("/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {requestURIPrefix + "never-issued"}}.Encode())
	wantStatus(t, "unknown request_uri", res, body, 400, "Invalid redirect_uri")
	if res.Header.Get("Location") != "" {
		t.Fatal("redirected")
	}
	// A pushed request needs no outer redirect_uri, even with two registered.
	uri := e.pushed(webPush)
	b, _ := e.signIn("alice", "alice-pass")
	if b.code(url.Values{"client_id": {"web"}, "request_uri": {uri}}) == "" {
		t.Fatal("no code")
	}
}

// /test/reset forgets pushed requests.
func TestPARForgottenOnReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	uri := e.pushed(webPush)
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	e.wantRequestURIRefused("after reset", "web", "http://app.test/cb", uri)
}

// takeIf hands an entry to one caller only, and leaves it when the
// predicate fails.
func TestCacheTakeIf(t *testing.T) {
	t.Parallel()
	c := newCache[*pushedRequest]()
	c.put("u", &pushedRequest{ClientID: "web"}, time.Minute)
	if _, ok := c.takeIf("u", func(p *pushedRequest) bool { return p.ClientID == "api" }); ok {
		t.Fatal("taken for another client")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := c.takeIf("u", func(p *pushedRequest) bool { return p.ClientID == "web" }); ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("taken %d times", wins.Load())
	}
}

// Spec: oauth-clients / Required and pushed
// Spec: oauth-clients / Required and not pushed
func TestPARRequired(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, requirePAR)
	res, _ := e.browser().get("/authorize?" + with(webQuery, "state", "s").Encode())
	wantObjectRefused(t, "plain request", res, "http://app.test/cb", "invalid_request")
	// A request object sent directly is not pushed either.
	k := rsaKey("k1")
	c, _ := e.srv.store.Client("web")
	c.JWKS = jwksOf(k)
	if err := e.srv.store.PutClient(c, false); err != nil {
		t.Fatal(err)
	}
	obj := k.signJWT("RS256", nil, e.requestClaims("web", "redirect_uri", "http://app.test/cb"))
	res, _ = e.browser().get("/authorize?" + url.Values{"client_id": {"web"}, "request": {obj}}.Encode())
	wantObjectRefused(t, "request object not pushed", res, "http://app.test/cb", "invalid_request")

	b, _ := e.signIn("alice", "alice-pass")
	if b.code(url.Values{"client_id": {"web"}, "request_uri": {e.pushed(webPush)}}) == "" {
		t.Fatal("no code for the pushed request")
	}
	// A pushed request object works as well.
	st, out := e.push(url.Values{"request": {obj}}, "web", "web-secret")
	if st != 201 {
		t.Fatalf("push a request object: %d %v", st, out)
	}
	if b.code(url.Values{"client_id": {"web"}, "request_uri": {out["request_uri"].(string)}}) == "" {
		t.Fatal("no code for the pushed request object")
	}
}

// Spec: oauth-clients / Set in the admin UI and registration
func TestPARRequiredSetInAdminAndRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"},
		"require_pushed_authorization_requests": {"on"}})
	wantRedirect(t, "admin save", res, "/admin/clients/web?msg=saved")
	if c, _ := e.srv.store.Client("web"); !c.RequirePushedAuthorizationRequests || c.Secret != "web-secret" {
		t.Fatalf("saved client %+v", c)
	}
	_, body := a.get("/admin/clients/web")
	if !strings.Contains(body, `name="require_pushed_authorization_requests" checked`) || !strings.Contains(body, "Require pushed authorization requests") {
		t.Fatalf("client page does not show the setting:\n%s", body)
	}
	res, _ = e.browser().get("/authorize?" + webQuery.Encode())
	wantObjectRefused(t, "web, plain request", res, "http://app.test/cb", "invalid_request")

	md, _ := json.Marshal(map[string]any{"redirect_uris": []string{"http://reg.test/cb"}, "require_pushed_authorization_requests": true})
	st, out := e.regCall("POST", "/register", "", string(md))
	if st != 201 || out["require_pushed_authorization_requests"] != true {
		t.Fatalf("register: %d %v", st, out)
	}
	id := out["client_id"].(string)
	if c, _ := e.srv.store.Client(id); !c.RequirePushedAuthorizationRequests {
		t.Fatalf("registered client %+v", c)
	}
	q := url.Values{"client_id": {id}, "redirect_uri": {"http://reg.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	res, _ = e.browser().get("/authorize?" + q.Encode())
	wantObjectRefused(t, "registered client, plain request", res, "http://reg.test/cb", "invalid_request")
	// Reads return it, and a client registered without it does not require PAR.
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 || read["require_pushed_authorization_requests"] != true {
		t.Fatalf("read: %d %v", st, read)
	}
	md, _ = json.Marshal(map[string]any{"redirect_uris": []string{"http://reg.test/cb"}, "require_pushed_authorization_requests": "yes"})
	st, out = e.regCall("POST", "/register", "", string(md))
	wantOAuthError(t, "not a boolean", st, out, 400, "invalid_client_metadata")
}

// In Entra mode the root /par serves the tenant's authorization endpoint
// too, and the ID token carries the tenant issuer.
func TestPAREntraMode(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	uri := e.pushed(webPush)
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/" + tenant + "/oauth2/v2.0/authorize?" + url.Values{"client_id": {"web"}, "request_uri": {uri}}.Encode()))
	cb := callbackParams(t, res)
	if cb.Get("code") == "" || cb.Get("state") != "p1" {
		t.Fatalf("callback %v", cb)
	}
	st, tok := e.tokenAt("/"+tenant+"/oauth2/v2.0/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["iss"] != e.ts.URL+"/"+tenant+"/v2.0" || c["nonce"] != "n1" {
		t.Fatalf("id token %v", c)
	}
}
