package server

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Entra refresh-token semantics (openspec change entra-refresh-semantics).

// entraRefreshEnv is an Entra-profile env with APIs api-b and api-c, each
// exposing read.
func entraRefreshEnv(t *testing.T, more func(*config.Config)) *env {
	t.Helper()
	// The profile through the file, so refresh_token_ttl gets its Entra
	// default.
	return newEnvJSON(t, `"emulate": {"profile": "entra", "entra": {"tenant_id": "`+tenant+`"}},`, func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "api-b", ClientSecret: "api-b-secret", RedirectURIs: []string{"http://api-b.test/cb"}, APIScopes: []string{"read"}},
			config.ClientSeed{ClientID: "api-c", ClientSecret: "api-c-secret", RedirectURIs: []string{"http://api-c.test/cb"}, APIScopes: []string{"read"}},
		)
		if more != nil {
			more(c)
		}
	})
}

// tenantAuthorize is the Entra tenant authorization endpoint (tenantToken
// is its token endpoint).
const tenantAuthorize = "/" + tenant + "/oauth2/v2.0/authorize"

// refreshScoped refreshes rt at path as client id (secret "" for a public
// client), with scope when it is not "".
func (e *env) refreshScoped(path, rt, scope, id, secret string) (int, map[string]any) {
	e.t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if secret == "" {
		form.Set("client_id", id)
		return e.tokenAt(path, form, "", "")
	}
	return e.tokenAt(path, form, id, secret)
}

// wantAADSTS fails unless the answer is status with error and error_codes
// [code].
func wantAADSTS(t *testing.T, what string, st int, out map[string]any, status int, errCode string, code float64) {
	t.Helper()
	codes, _ := out["error_codes"].([]any)
	if st != status || out["error"] != errCode || len(codes) != 1 || codes[0] != code {
		t.Fatalf("%s: got %d %v, want %d %s [%v]", what, st, out, status, errCode, code)
	}
}

// Spec: emulation-profiles / Refresh for another API
func TestEntraRefreshOtherAPI(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, nil)
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access api://api-b/read")
	rt := tok["refresh_token"].(string)
	st, out := e.refreshScoped(tenantToken, rt, "openid offline_access api://api-c/read", "web", "web-secret")
	if st != 200 || out["refresh_token"] == nil || out["id_token"] == nil {
		t.Fatalf("refresh for api-c: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-c" || at["scp"] != "read" {
		t.Fatalf("access token for api-c: %v", at)
	}
	// The first API named wins.
	st, out = e.refreshScoped(tenantToken, out["refresh_token"].(string), "api://api-c/read api://api-b/read", "web", "web-secret")
	if st != 200 {
		t.Fatalf("refresh for two APIs: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-c" {
		t.Fatalf("access token for two APIs: %v", at)
	}
}

// Spec: emulation-profiles / API the user has not agreed to
func TestEntraRefreshUnagreedAPI(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Consent = true
			}
		}
	})
	granted := []string{"openid", "offline_access", "api://api-b/read"}
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(x *store.User) error {
		x.Consents = map[string]store.Consent{"web": {Scopes: granted}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access api://api-b/read")
	rt := tok["refresh_token"].(string)
	st, out := e.refreshScoped(tenantToken, rt, "api://api-c/read", "web", "web-secret")
	wantAADSTS(t, "API not agreed to", st, out, 400, "invalid_grant", 65001)
	st, out = e.refreshScoped(tenantToken, rt, "api://api-b/delete", "web", "web-secret")
	wantAADSTS(t, "scope the API does not expose", st, out, 400, "invalid_scope", 70011)
	st, out = e.refreshScoped(tenantToken, rt, "api://api-b/read", "web", "web-secret")
	if st != 200 {
		t.Fatalf("refresh for the agreed API: %d %v", st, out)
	}
	if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
		t.Fatalf("access token for api-b: %v", at)
	}
}

// Spec: emulation-profiles / Scope outside the grant at refresh
func TestEntraRefreshUngrantedScope(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, nil)
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	rt := tok["refresh_token"].(string)
	st, out := e.refreshScoped(tenantToken, rt, "openid custom.scope", "web", "web-secret")
	wantAADSTS(t, "a scope that was never granted", st, out, 400, "invalid_grant", 65001)
	if st, out := e.refreshScoped(tenantToken, rt, "openid offline_access", "web", "web-secret"); st != 200 {
		t.Fatalf("refresh with granted scopes: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Old refresh token still works
func TestEntraRefreshReuse(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, nil)
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	r1 := tok["refresh_token"].(string)
	refresh := func(what, rt string) string {
		t.Helper()
		st, out := e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
		next, _ := out["refresh_token"].(string)
		if st != 200 || next == "" || next == rt {
			t.Fatalf("%s: %d %v", what, st, out)
		}
		return next
	}
	r2 := refresh("first use of R1", r1)
	refresh("R1 again", r1)
	refresh("R2", r2)
}

// Spec: oidc / Rotation without a profile only
func TestRefreshRotationWithoutProfileOnly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		mutate func(*config.Config)
		want   int
	}{{"Entra", withTenant, 200}, {"no profile", nil, 400}} {
		e := newEnvCfg(t, c.mutate)
		_, tok := e.codeFlow("/authorize", "/token", "openid offline_access")
		rt := tok["refresh_token"].(string)
		if st, out := e.refreshScoped("/token", rt, "", "web", "web-secret"); st != 200 {
			t.Fatalf("%s: first use: %d %v", c.name, st, out)
		}
		st, out := e.refreshScoped("/token", rt, "", "web", "web-secret")
		if st != c.want || (c.want == 400 && out["error"] != "invalid_grant") {
			t.Fatalf("%s: old refresh token again: %d %v, want %d", c.name, st, out, c.want)
		}
	}
}

// Spec: emulation-profiles / Lifetime and expiry
func TestEntraRefreshLifetime(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, nil)
	clock := e.clock()
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	r1 := tok["refresh_token"].(string)
	clock.add(60 * 24 * time.Hour)
	st, out := e.refreshScoped(tenantToken, r1, "", "web", "web-secret")
	if st != 200 {
		t.Fatalf("R1 at day 60: %d %v", st, out)
	}
	r2 := out["refresh_token"].(string)
	clock.add(31 * 24 * time.Hour)
	st, out = e.refreshScoped(tenantToken, r1, "", "web", "web-secret")
	wantAADSTS(t, "R1 at day 91", st, out, 400, "invalid_grant", 700082)
	// Kept only to say it expired: introspection finds it inactive.
	if st, _, out := e.call("POST", "/introspect", url.Values{"token": {r1}}, basic("web", "web-secret")); st != 200 || out["active"] != false {
		t.Fatalf("introspecting R1 at day 91: %d %v", st, out)
	}
	if st, out := e.refreshScoped(tenantToken, r2, "", "web", "web-secret"); st != 200 {
		t.Fatalf("R2 at day 91: %d %v", st, out)
	}
}

// withPublicApps gives spa (public, second factor optional) the redirect
// URI https://app.test/cb and adds the public client cli.
func withPublicApps(c *config.Config) {
	for i := range c.Clients {
		if cl := &c.Clients[i]; cl.ClientID == "spa" {
			cl.RedirectURIs, cl.MFA = []string{"https://app.test/cb"}, "optional"
		}
	}
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "cli", Public: true, RedirectURIs: []string{"http://cli.test/cb"}})
}

// publicTokens signs alice in to public client id and redeems the code at
// the tenant token endpoint, with the Origin o when it is not "".
func (e *env) publicTokens(id, ru, o string) map[string]any {
	e.t.Helper()
	code, v := e.appCode(id, ru)
	st, _, out := e.call("POST", tenantToken, appForm(id, ru, code, v), origin(o))
	if st != 200 || out["refresh_token"] == nil {
		e.t.Fatalf("code for %s: %d %v", id, st, out)
	}
	return out
}

// Spec: emulation-profiles / SPA refresh token expires after a day
// Spec: emulation-profiles / Same client without Origin
func TestEntraSPARefresh(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withPublicApps)
	clock := e.clock()
	spa := e.publicTokens("spa", "https://app.test/cb", "https://app.test")
	cli := e.publicTokens("cli", "http://cli.test/cb", "")
	refresh := func(id, rt, o string) (int, map[string]any) {
		st, _, out := e.call("POST", tenantToken, url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {rt}}, origin(o))
		return st, out
	}
	clock.add(23 * time.Hour)
	st, out := refresh("spa", spa["refresh_token"].(string), "https://app.test")
	if st != 200 || out["refresh_token"] == nil {
		t.Fatalf("spa after 23 hours: %d %v", st, out)
	}
	clock.add(2 * time.Hour)
	st, out = refresh("spa", out["refresh_token"].(string), "https://app.test")
	wantAADSTS(t, "spa after 25 hours", st, out, 400, "invalid_grant", 700084)
	if st, out := refresh("cli", cli["refresh_token"].(string), ""); st != 200 {
		t.Fatalf("cli after 25 hours: %d %v", st, out)
	}
}

// A single-page app's refresh token keeps its fixed expiry across a restart
// with sessions.persist.
func TestEntraSPARefreshSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, func(c *config.Config) {
		withTenant(c)
		withPublicApps(c)
	})
	spa := e.publicTokens("spa", "https://app.test/cb", "https://app.test")
	e.mustRestart(nil)
	if raw, err := os.ReadFile(file); err != nil || !strings.Contains(string(raw), `"spa_expires"`) {
		t.Fatalf("sessions file without the fixed expiry: %v %s", err, raw)
	}
	e.clock().add(25 * time.Hour)
	st, _, out := e.call("POST", tenantToken, url.Values{"grant_type": {"refresh_token"}, "client_id": {"spa"}, "refresh_token": {spa["refresh_token"].(string)}}, origin("https://app.test"))
	wantAADSTS(t, "spa after a restart and 25 hours", st, out, 400, "invalid_grant", 700084)
}

// threeRefreshTokens gives alice refresh tokens of public client cli from
// a password sign-in, of public client cli2 from a passkey sign-in and of
// confidential client web from a password sign-in. It returns them by
// client, and alice's password browser with its CSRF token.
func (e *env) threeRefreshTokens() (map[string]string, *browser, string) {
	e.t.Helper()
	t := e.t
	b, csrf := e.signIn("alice", "alice-pass")
	k := b.registerKey(csrf, "alice-key")
	rts := map[string]string{}
	redeem := func(b *browser, id, ru string, q url.Values, verifier string) {
		t.Helper()
		res, _ := b.follow(b.get("/authorize?" + q.Encode()))
		code := callbackParams(t, res).Get("code")
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {ru}}
		var st int
		var out map[string]any
		if verifier == "" {
			st, out = e.tokenAt(tenantToken, form, id, id+"-secret")
		} else {
			form.Set("client_id", id)
			form.Set("code_verifier", verifier)
			st, out = e.tokenAt(tenantToken, form, "", "")
		}
		rt, _ := out["refresh_token"].(string)
		if st != 200 || rt == "" {
			t.Fatalf("tokens for %s: %d %v", id, st, out)
		}
		rts[id] = rt
	}
	query := func(id, ru, challenge string) url.Values {
		q := url.Values{"client_id": {id}, "redirect_uri": {ru}, "response_type": {"code"}, "scope": {"openid offline_access"}}
		if challenge != "" {
			q.Set("code_challenge", challenge)
			q.Set("code_challenge_method", "S256")
		}
		return q
	}
	v, ch := pkce()
	redeem(b, "cli", "http://cli.test/cb", query("cli", "http://cli.test/cb", ch), v)
	redeem(b, "web", "http://app.test/cb", query("web", "http://app.test/cb", ""), "")
	// A passkey sign-in in another browser.
	b2 := e.browser()
	_, body := b2.follow(b2.get("/authorize?" + query("cli2", "http://cli2.test/cb", ch).Encode()))
	flow := match(t, reFlow, body)
	_, opts := b2.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out := b2.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, "")
	if st != 200 {
		t.Fatalf("passkey sign-in: %d %v", st, out)
	}
	res, _ := b2.follow(b2.get(out["redirect"].(string)))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")}, "redirect_uri": {"http://cli2.test/cb"},
		"client_id": {"cli2"}, "code_verifier": {v}}
	st, tok := e.tokenAt(tenantToken, form, "", "")
	if st != 200 || tok["refresh_token"] == nil {
		t.Fatalf("tokens for cli2: %d %v", st, tok)
	}
	if amr := amrOf(e.idClaims(tok["id_token"].(string))); strings.Contains(amr, "pwd") {
		t.Fatalf("passkey sign-in with amr %s", amr)
	}
	rts["cli2"] = tok["refresh_token"].(string)
	return rts, b, csrf
}

// wantRefreshes refreshes each client's token at the tenant endpoint and
// fails unless the clients in revoked get 50173 and the others 200.
func (e *env) wantRefreshes(what string, rts map[string]string, revoked ...string) {
	e.t.Helper()
	for id, rt := range rts {
		secret := ""
		if id == "web" {
			secret = "web-secret"
		}
		st, out := e.refreshScoped(tenantToken, rt, "", id, secret)
		if slices.Contains(revoked, id) {
			wantAADSTS(e.t, what+": "+id, st, out, 400, "invalid_grant", 50173)
		} else if st != 200 {
			e.t.Fatalf("%s: %s: %d %v", what, id, st, out)
		}
	}
}

func withCLI2(c *config.Config) {
	withPublicApps(c)
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "cli2", Public: true, RedirectURIs: []string{"http://cli2.test/cb"}})
}

// Spec: emulation-profiles / User changes the password
func TestEntraRefreshPasswordChange(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withCLI2)
	rts, b, csrf := e.threeRefreshTokens()
	res, _ := b.post("/account/password", url.Values{"csrf": {csrf}, "current": {"alice-pass"}, "new": {"new-password"}, "confirm": {"new-password"}})
	wantRedirect(t, "password change", res, "/account?msg=password")
	e.wantRefreshes("after the user's change", rts, "cli")
}

// Spec: emulation-profiles / Administrator sets the password
func TestEntraRefreshAdminPassword(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withCLI2)
	rts, _, _ := e.threeRefreshTokens()
	a, csrf := e.signIn("admin", "admin-pass")
	alice := e.user("alice")
	res, _ := a.post("/admin/users/"+alice.ID, url.Values{"csrf": {csrf}, "username": {"alice"}, "email": {"alice@x.test"}, "name": {"Alice"},
		"groups": {"eng"}, "claims": {`{"dept": "R&D"}`}, "password": {"admin-set-pass"}})
	wantRedirect(t, "admin save", res, "/admin/users/"+alice.ID+"?msg=saved")
	e.wantRefreshes("after the administrator's change", rts, "cli", "cli2")
}

// Spec: emulation-profiles / Test API sets the password
func TestEntraRefreshTestAPIPassword(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, func(c *config.Config) { withCLI2(c); withAPI(c) })
	rts, _, _ := e.threeRefreshTokens()
	e.testUserPatch("alice", `{"password": "api-set-pass"}`)
	e.wantRefreshes("after the test API's change", rts, "cli", "cli2")
}

// Spec: emulation-profiles / Sign-out leaves refresh tokens
func TestEntraRefreshSignOut(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, withCLI2)
	rts, b, _ := e.threeRefreshTokens()
	if res, _ := b.get("/" + tenant + "/oauth2/v2.0/logout"); res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("sign-out: %d", res.StatusCode)
	}
	e.wantRefreshes("after sign-out", rts)
}

var reGUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// wantEntraError fails unless out is Entra's error body for code.
func wantEntraError(t *testing.T, what string, st int, out map[string]any, errCode string, code float64) {
	t.Helper()
	wantAADSTS(t, what, st, out, 400, errCode, code)
	desc, _ := out["error_description"].(string)
	trace, _ := out["trace_id"].(string)
	corr, _ := out["correlation_id"].(string)
	ts, _ := out["timestamp"].(string)
	if !strings.HasPrefix(desc, fmt.Sprintf("AADSTS%d: ", int(code))) || !strings.Contains(desc, "Trace ID: "+trace) ||
		!strings.Contains(desc, "Correlation ID: "+corr) || !strings.Contains(desc, "Timestamp: "+ts) {
		t.Fatalf("%s: error_description %q", what, desc)
	}
	if !reGUID.MatchString(trace) || !reGUID.MatchString(corr) || trace == corr {
		t.Fatalf("%s: trace_id %q, correlation_id %q", what, trace, corr)
	}
	if _, err := time.Parse("2006-01-02 15:04:05Z", ts); err != nil {
		t.Fatalf("%s: timestamp %q: %v", what, ts, err)
	}
}

// Spec: emulation-profiles / Error body (Entra)
func TestEntraRefreshErrors(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "other", ClientSecret: "other-secret", RedirectURIs: []string{"http://other.test/cb"}})
	})
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	rt := tok["refresh_token"].(string)
	st, out := e.refreshScoped(tenantToken, "never-issued", "", "web", "web-secret")
	wantEntraError(t, "unknown token", st, out, "invalid_grant", 9002313)
	st, out = e.refreshScoped(tenantToken, rt, "", "other", "other-secret")
	wantEntraError(t, "another client's token", st, out, "invalid_grant", 70000)
	alice := e.user("alice")
	if _, err := e.srv.store.UpdateUser(alice.ID, func(x *store.User) error { x.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	st, out = e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
	wantEntraError(t, "disabled user", st, out, "invalid_grant", 50057)
	if err := e.srv.store.DeleteUser(alice.ID); err != nil {
		t.Fatal(err)
	}
	st, out = e.refreshScoped(tenantToken, rt, "", "web", "web-secret")
	wantEntraError(t, "deleted user", st, out, "invalid_grant", 50034)
}

// Spec: emulation-profiles / Root token endpoint keeps IdPify's errors
func TestEntraRefreshErrorsAtRoot(t *testing.T) {
	t.Parallel()
	e := entraRefreshEnv(t, nil)
	st, out := e.refreshScoped("/token", "never-issued", "", "web", "web-secret")
	if st != 400 || out["error"] != "invalid_grant" || out["error_codes"] != nil || out["trace_id"] != nil {
		t.Fatalf("unknown token at /token: %d %v", st, out)
	}
}

// A configured refresh_token_ttl applies under the Entra profile too.
func TestEntraRefreshConfiguredLifetime(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, `"tokens": {"refresh_token_ttl": "1h"},`, withTenant)
	clock := e.clock()
	_, tok := e.codeFlow(tenantAuthorize, tenantToken, "openid offline_access")
	clock.add(2 * time.Hour)
	st, out := e.refreshScoped(tenantToken, tok["refresh_token"].(string), "", "web", "web-secret")
	wantAADSTS(t, "after 2 hours", st, out, 400, "invalid_grant", 700082)
}
