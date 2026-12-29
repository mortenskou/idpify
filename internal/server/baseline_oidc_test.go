package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Tests added while writing the baseline specs (openspec change
// baseline-specs) for OIDC scenarios that had no test.

func TestDiscoveryListsSupportedFeatures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, _, d := e.call("GET", "/.well-known/openid-configuration", nil, nil)

	// Spec: oidc / Supported features
	for key, want := range map[string]string{
		"response_types_supported":                   "[code id_token id_token token code id_token code token code id_token token]",
		"response_modes_supported":                   "[query fragment form_post jwt query.jwt fragment.jwt form_post.jwt]",
		"authorization_signing_alg_values_supported": "[RS256]",
		"grant_types_supported":                      "[authorization_code implicit refresh_token client_credentials]",
		"id_token_signing_alg_values_supported":      "[RS256]",
		"code_challenge_methods_supported":           "[S256 plain]",
		"token_endpoint_auth_methods_supported":      "[client_secret_basic client_secret_post none private_key_jwt client_secret_jwt]",
		"acr_values_supported":                       "[1fa mfa]",
	} {
		if got := fmt.Sprint(d[key]); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	if got := mustJSON(d["response_types_supported"]); got != `["code","id_token","id_token token","code id_token","code token","code id_token token"]` {
		t.Errorf("response_types_supported = %s", got)
	}
}

func TestAuthorizationCodeAndRequestExpire(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	form := func(code string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
	}

	// Spec: oidc / Code older than a minute
	code := b.code(webQuery)
	e.srv.codes.mu.Lock()
	left := time.Until(e.srv.codes.m[code].exp)
	e.srv.codes.mu.Unlock()
	if left > time.Minute || left < 50*time.Second {
		t.Fatalf("code lifetime %v, want 1 minute", left)
	}
	g, _ := e.srv.codes.get(code)
	e.srv.codes.put(code, g, -time.Second) // as if the minute had passed
	st, out := e.token(form(code), "web", "web-secret")
	wantOAuthError(t, "expired code", st, out, 400, "invalid_grant")

	// Spec: oidc / Expired request
	nb := e.browser()
	nb.follow(nb.get("/authorize?" + webQuery.Encode()))
	var id string
	var p *Pending
	e.srv.pending.each(func(k string, v *Pending) { id, p = k, v })
	e.srv.pending.mu.Lock()
	left = time.Until(e.srv.pending.m[id].exp)
	e.srv.pending.mu.Unlock()
	if left > 15*time.Minute || left < 15*time.Minute-10*time.Second {
		t.Fatalf("request lifetime %v, want 15 minutes", left)
	}
	e.srv.pending.put(id, p, -time.Second)
	res, body := nb.get("/authorize/resume?req=" + url.QueryEscape(id))
	wantStatus(t, "resume an expired request", res, body, 400, "Login request expired")
}

func TestPromptLoginAsksOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")

	// Spec: oidc / prompt=login
	res, body := b.follow(b.get("/authorize?" + with(webQuery, "prompt", "login").Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Fatalf("prompt=login did not ask for sign-in: %d", res.StatusCode)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	if callbackParams(t, res).Get("code") == "" {
		t.Fatal("no code after one fresh sign-in")
	}
}

func TestTokenResponseContents(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Spec changed: refresh tokens need offline_access, so the request asks
	// for it to get the refresh token Successful redemption expects.
	b, tok := e.webTokens(with(webQuery, "scope", "openid profile email groups offline_access"))

	// Spec: oidc / Successful redemption
	for _, k := range []string{"access_token", "id_token", "refresh_token", "expires_in"} {
		if tok[k] == nil {
			t.Errorf("token response has no %s", k)
		}
	}
	if tok["token_type"] != "Bearer" || tok["scope"] != "openid profile email groups offline_access" {
		t.Fatalf("token response %v", tok)
	}

	// Spec: oidc / Profile, email and groups
	c := e.idClaims(tok["id_token"].(string))
	if c["name"] != "Alice" || c["preferred_username"] != "alice" || c["email"] != "alice@x.test" || c["email_verified"] != true ||
		c["dept"] != "R&D" || fmt.Sprint(c["groups"]) != "[eng]" {
		t.Fatalf("id_token claims %v", c)
	}

	// Spec: oidc / Scope without openid
	st, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(with(webQuery, "scope", "profile"))},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || out["access_token"] == nil || out["id_token"] != nil {
		t.Fatalf("scope without openid: %d %v", st, out)
	}

	// Spec: oidc / Requested scope is returned
	st, out = e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"api"}}, "web", "web-secret")
	if st != 200 || out["scope"] != "api" {
		t.Fatalf("client_credentials scope: %d %v", st, out)
	}
	if _, c, err := e.srv.keys().set.Verify(out["access_token"].(string)); err != nil || c["scope"] != "api" {
		t.Fatalf("client access token scope %v %v", c["scope"], err)
	}
}

func TestRevokeLeavesAccessTokensAlone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(webQuery)
	at := tok["access_token"].(string)

	// Spec: oidc / Access token
	st, _, _ := e.call("POST", "/revoke", url.Values{"token": {at}}, basic("web", "web-secret"))
	if st != 200 {
		t.Fatalf("revoke access token: %d", st)
	}
	st, _, out := e.call("POST", "/introspect", url.Values{"token": {at}}, basic("web", "web-secret"))
	if st != 200 || out["active"] != true {
		t.Fatalf("access token after revoke: %d %v", st, out)
	}
}
