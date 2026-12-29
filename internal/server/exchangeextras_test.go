package server

import (
	"net/url"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Actor tokens, resource indicators and subject tokens with an aud array
// (openspec change token-exchange-extras).

// withChain lets api-b exchange too and adds api-c exposing write.
func withChain(c *config.Config) {
	for i := range c.Clients {
		if c.Clients[i].ClientID == "api-b" {
			c.Clients[i].TokenExchange = true
		}
	}
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "api-c", ClientSecret: "api-c-secret",
		RedirectURIs: []string{"http://api-c.test/cb"}, APIScopes: []string{"write"}})
}

// appToken is a client credentials token of client (secret <id>-secret).
func (e *env) appToken(client string, kv ...string) string {
	e.t.Helper()
	st, out := e.token(with(url.Values{"grant_type": {"client_credentials"}}, kv...), client, client+"-secret")
	if st != 200 {
		e.t.Fatalf("client credentials for %s: %d %v", client, st, out)
	}
	return out["access_token"].(string)
}

func actor(tok string) []string {
	return []string{"actor_token", tok, "actor_token_type", accessTokenType}
}

// Spec: oidc / Resource only
func TestRFC8693ResourceOnly(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	st, out := e.exchange(rfc8693(e.subjectToken(), "scope", "", "resource", "api://api-b"))
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read write" {
		t.Fatalf("access token %v", at)
	}
}

// Spec: oidc / Subject token with an aud array
func TestExchangeAudArray(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, func(c *config.Config) {
		withAPIs(c)
		c.Clients[0].TokenExchange = true // web
	})
	tok := e.signedAccessToken(map[string]any{"iss": e.auth0Iss(), "sub": "auth0|u-alice", "client_id": "web", "azp": "web",
		"aud": []string{"api-a", e.auth0Iss() + "userinfo"}, "scope": "openid", "auth_time": time.Now().Unix(), "jti": "j1"})
	st, out := e.token(rfc8693(tok), "api-a", "api-a-secret")
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	if aud := e.claimsOf(out, "access_token")["aud"]; !audienceHas(aud, []string{"api-b"}) {
		t.Fatalf("aud %v", aud)
	}
	st, out = e.token(rfc8693(tok), "web", "web-secret")
	wantOAuthError(t, "web", st, out, 400, "invalid_grant")
}

// Spec: oidc / Delegation
// Spec: oidc / Delegation chain
func TestExchangeActor(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withChain)
	subject := e.subjectToken()
	st, out := e.exchange(rfc8693(subject, actor(e.appToken("api-a"))...))
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, out)
	}
	tok := out["access_token"].(string)
	at := e.idClaims(tok)
	if at["sub"] != e.idClaims(subject)["sub"] || jsonOf(at["act"]) != `{"sub":"api-a"}` {
		t.Fatalf("access token %v", at)
	}
	if in := e.introspect(tok); jsonOf(in["act"]) != `{"sub":"api-a"}` {
		t.Fatalf("introspection %v", in)
	}
	// api-b passes it on, acting itself.
	st, out = e.token(rfc8693(tok, append([]string{"scope", "api://api-c/write"}, actor(e.appToken("api-b"))...)...), "api-b", "api-b-secret")
	if st != 200 {
		t.Fatalf("chain: %d %v", st, out)
	}
	if act := jsonOf(e.idClaims(out["access_token"].(string))["act"]); act != `{"act":{"sub":"api-a"},"sub":"api-b"}` {
		t.Fatalf("chain act %s", act)
	}
	// Without an actor token the subject token's act is kept.
	st, out = e.token(rfc8693(tok, "scope", "api://api-c/write"), "api-b", "api-b-secret")
	if st != 200 {
		t.Fatalf("without actor: %d %v", st, out)
	}
	if act := jsonOf(e.idClaims(out["access_token"].(string))["act"]); act != `{"sub":"api-a"}` {
		t.Fatalf("kept act %s", act)
	}
}

// Spec: oidc / Invalid actor tokens
func TestExchangeActorInvalid(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	tok := e.subjectToken()
	cc := e.appToken("api-a")
	for name, form := range map[string]url.Values{
		"ID token type":  rfc8693(tok, "actor_token", cc, "actor_token_type", "urn:ietf:params:oauth:token-type:id_token"),
		"type, no token": rfc8693(tok, "actor_token_type", accessTokenType),
	} {
		st, out := e.exchange(form)
		wantOAuthError(t, name, st, out, 400, "invalid_request")
	}
	e.setClientFault("api-a", faultExpired)
	expired := e.appToken("api-a")
	e.setClientFault("api-a", "")
	bob := e.apiTestToken("api-a", "bob", "openid")["access_token"].(string)
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]string{
		"broken signature": jose.Tamper(cc),
		"expired":          expired,
		"another client's": e.appToken("web"),
		"disabled user":    bob,
		"garbage":          "garbage",
	} {
		st, out := e.exchange(rfc8693(tok, actor(a)...))
		wantOAuthError(t, name, st, out, 400, "invalid_grant")
	}
}

// resourceCode signs alice in to web with the extra parameters and
// returns the redirect's parameters.
func (e *env) resourceCode(kv ...string) url.Values {
	e.t.Helper()
	b := e.browser()
	q := with(url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "state": {"s"}, "nonce": {"n"}}, kv...)
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if res.StatusCode == 200 {
		res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	}
	return callbackParams(e.t, res)
}

// Spec: oidc / Authorization request with a resource
// Spec: oidc / Resource when redeeming
func TestResourceAuthorization(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withChain)
	cb := e.resourceCode("scope", "openid read offline_access", "resource", "api://api-b")
	code := url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}
	st, out := e.token(with(code, "resource", "api://api-b"), "web", "web-secret")
	if st != 200 {
		t.Fatalf("code: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" || at["scope"] != "read" {
		t.Fatalf("access token %v", at)
	}
	refresh := func(rt, res string) (int, map[string]any) {
		return e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "resource": {res}}, "web", "web-secret")
	}
	st, out = refresh(out["refresh_token"].(string), "api://api-b")
	if st != 200 || e.idClaims(out["access_token"].(string))["aud"] != "api-b" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	rt := out["refresh_token"].(string)
	st, out = refresh(rt, "api://api-c")
	wantOAuthError(t, "refresh for another API", st, out, 400, "invalid_target")
	// The refused request used the refresh token up.
	st, out = refresh(rt, "api://api-b")
	wantOAuthError(t, "after the refusal", st, out, 400, "invalid_grant")
	// A code for one API, redeemed for another.
	cb = e.resourceCode("scope", "openid read", "resource", "api://api-b")
	st, out = e.token(with(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "resource", "api://api-c"), "web", "web-secret")
	wantOAuthError(t, "code for another API", st, out, 400, "invalid_target")
}

// Spec: oidc / Client credentials with a resource
func TestResourceClientCredentials(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "https://api.example/", ClientSecret: "s",
			RedirectURIs: []string{"http://x.test/cb"}, APIScopes: []string{"read", "write"}})
	})
	at := e.idClaims(e.appToken("web", "resource", "https://api.example/"))
	if at["aud"] != "https://api.example/" || at["scope"] != "read write" {
		t.Fatalf("access token %v", at)
	}
	at = e.idClaims(e.appToken("web", "resource", "api://api-b", "scope", "write"))
	if at["aud"] != "api-b" || at["scope"] != "write" {
		t.Fatalf("with scope: %v", at)
	}
}

// Spec: oidc / Mistaken resources
func TestResourceMistaken(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, withChain)
	for name, form := range map[string]url.Values{
		"not absolute": {"resource": {"api-b"}},
		"fragment":     {"resource": {"api://api-b#x"}},
		"no API":       {"resource": {"api://web"}},
		"twice":        {"resource": {"api://api-b", "api://api-b"}},
		"other API":    {"resource": {"api://api-c"}, "scope": {"api://api-b/read"}},
		"unknown":      {"resource": {"api://nothing"}},
	} {
		form.Set("grant_type", "client_credentials")
		st, out := e.token(form, "web", "web-secret")
		wantOAuthError(t, name, st, out, 400, "invalid_target")
	}
}

// Spec: oidc / Mistaken resource at authorization
func TestResourceMistakenAuthorization(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t)
	if cb := e.resourceCode("resource", "api://nothing"); cb.Get("error") != "invalid_target" {
		t.Fatalf("callback %v", cb)
	}
}

// Spec: oidc / Resource at a provider's paths
func TestResourceProviderPaths(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, withAPIs)
	path := oktaDefault + "/v1/token"
	st, out := e.tokenAt(path, rfc8693(e.subjectToken(), "resource", "api://api-b"), "api-a", "api-a-secret")
	wantOAuthError(t, "exchange", st, out, 400, "invalid_target")
	st, out = e.tokenAt(path, url.Values{"grant_type": {"client_credentials"}, "scope": {"api://api-b/read"}, "resource": {"api://nothing"}}, "api-a", "api-a-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
}
