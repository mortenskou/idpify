package server

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// A refresh token comes only with offline_access in the granted scope.

// Spec: oidc / Code without offline_access
func TestOfflineCodeWithout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(with(webQuery, "scope", "openid profile email"))
	if tok["access_token"] == nil || tok["id_token"] == nil || tok["scope"] != "openid profile email" {
		t.Fatalf("token response: %v", tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without offline_access: %v", tok)
	}
}

// Spec: oidc / Through the tenant token endpoint
func TestOfflineTenantTokenEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	authorize, token := "/"+tenant+"/oauth2/v2.0/authorize", "/"+tenant+"/oauth2/v2.0/token"
	_, tok := e.codeFlow(authorize, token, "openid profile offline_access")
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token with offline_access: %v", tok)
	}
	if st, out := e.tokenAt(token, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh at the tenant token endpoint: %d %v", st, out)
	}
	_, tok = e.codeFlow(authorize, token, "openid profile")
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without offline_access: %v", tok)
	}
}

// Spec: oidc / Narrowing away offline_access
func TestOfflineNarrowedAway(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, tok := e.webTokens(with(webQuery, "scope", "openid email offline_access"))
	rt := tok["refresh_token"].(string)
	refresh := func(kv ...string) (int, map[string]any) {
		return e.token(with(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, kv...), "web", "web-secret")
	}
	st, out := refresh("scope", "openid email")
	if st != 200 || out["scope"] != "openid email" || out["access_token"] == nil || out["id_token"] == nil {
		t.Fatalf("narrowed refresh: %d %v", st, out)
	}
	if _, ok := out["refresh_token"]; ok {
		t.Fatalf("refresh token after narrowing away offline_access: %v", out)
	}
	st, out = refresh()
	wantOAuthError(t, "used refresh token", st, out, 400, "invalid_grant")
}

// Spec: oidc / Password grant without offline_access
func TestOfflinePasswordGrantWithout(t *testing.T) {
	t.Parallel()
	e := passwordGrantEnv(t, true)
	st, tok := e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"},
		"scope": {"openid email"}}, "web", "web-secret")
	if st != 200 || tok["id_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("password grant: %d %v", st, tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without offline_access: %v", tok)
	}
}

// Spec: oidc / Device code without offline_access
func TestOfflineDeviceCodeWithout(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	clk := e.clock()
	out := e.deviceCode("openid profile")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	clk.add(5 * time.Second)
	st, tok := e.poll(out["device_code"].(string))
	if st != 200 || tok["id_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("poll after allow: %d %v", st, tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without offline_access: %v", tok)
	}
}

// Spec: oidc / Offline access unchecked
func TestOfflineConsentUnchecked(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, consentFor("web"))
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid profile offline_access"))
	res, _ := b.choose(form, "profile")
	tok := e.redeemWeb(codeFrom(t, res))
	if tok["scope"] != "openid profile" {
		t.Fatalf("token response scope: %v", tok["scope"])
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token with offline_access unchecked: %v", tok)
	}
	if got := e.consentScopes("alice", "web"); len(got) != 2 || got[0] != "openid" || got[1] != "profile" {
		t.Fatalf("stored consent: %v", got)
	}
}

// Spec: operation / Default scope has no refresh token
func TestOfflineTestTokenDefault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice"}`)
	tok := map[string]any{}
	json.Unmarshal([]byte(raw), &tok)
	if st != 200 || tok["scope"] != "openid" || tok["id_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("test token: %d %v", st, tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token for the default scope: %v", tok)
	}
}

// Spec: oidc / Client credentials with offline_access
func TestOfflineClientCredentials(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, tok := e.token(url.Values{"grant_type": {"client_credentials"}, "scope": {"offline_access"}}, "web", "web-secret")
	if st != 200 || tok["access_token"] == nil {
		t.Fatalf("client_credentials: %d %v", st, tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without a user: %v", tok)
	}
}

// Spec: oidc / Offline access without prompt=consent
func TestOfflineWithoutPromptConsent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	q := with(webQuery, "scope", "openid offline_access")
	if q.Has("prompt") {
		t.Fatal("the request must not carry prompt")
	}
	_, tok := e.webTokens(q)
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token without prompt=consent: %v", tok)
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh: %d %v", st, out)
	}
}

// Spec: oidc / Scopes listed
func TestDiscoveryScopesListed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withAPIs(c) })
	for _, p := range []string{"/.well-known/openid-configuration", "/" + tenant + "/v2.0/.well-known/openid-configuration"} {
		if got := mustJSON(e.discovery(p)["scopes_supported"]); got != `["openid","profile","email","groups","offline_access"]` {
			t.Errorf("%s: scopes_supported %s", p, got)
		}
	}
}

// Spec: decoupled-flows / CIBA without offline_access
func TestOfflineCIBAWithout(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	clk := e.clock()
	id := e.cibaStart("openid profile")
	e.allowFirst()
	clk.add(5 * time.Second)
	st, tok := e.cibaPoll(id)
	if st != 200 || tok["id_token"] == nil || tok["access_token"] == nil {
		t.Fatalf("poll after allow: %d %v", st, tok)
	}
	if _, ok := tok["refresh_token"]; ok {
		t.Fatalf("refresh token without offline_access: %v", tok)
	}
}
