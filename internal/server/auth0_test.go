package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Auth0 compatibility (openspec change emulate-auth0). As in the spec,
// client api exposes read:messages and write:messages, web is a
// confidential client with redirect URI https://app.test/callback and
// post-logout redirect URI https://app.test/, and alice's ID is u-alice.
// The configured issuer is the test server's URL, so the Auth0 issuer is
// that URL with a slash.

// auth0Block chooses the Auth0 profile with no settings.
const auth0Block = `"emulate": {"profile": "auth0"},`

// auth0With chooses the Auth0 profile with these settings (the members of
// emulate.auth0).
func auth0With(settings string) string {
	return `"emulate": {"profile": "auth0", "auth0": {` + settings + `}},`
}

// auth0Set changes the Auth0 settings after loading, for settings that
// name the clients auth0Clients adds (loading checks them against the
// file's clients).
func auth0Set(f func(a *config.Auth0Settings)) func(*config.Config) {
	return func(c *config.Config) { f(&c.Emulate.Auth0) }
}

// auth0DefaultAPI sets default_audience to api.
var auth0DefaultAPI = auth0Set(func(a *config.Auth0Settings) { a.DefaultAudience = "api" })

// auth0Clients sets up the spec's clients and users.
func auth0Clients(c *config.Config) {
	withAPI(c)
	c.Users[0].ID = "u-alice"
	c.Users[1].MFA, c.Users[1].TOTPSecret, c.Users[1].ID = "optional", "", "u-bob" // bob signs in with a password only
	c.Clients[0].RedirectURIs = []string{"https://app.test/callback"}
	c.Clients[0].PostLogoutRedirectURIs = []string{"https://app.test/"}
	c.Clients = append(c.Clients,
		config.ClientSeed{ClientID: "api", ClientSecret: "api-secret", RedirectURIs: []string{"https://api.test/cb"},
			APIScopes: []string{"read:messages", "write:messages"}},
		config.ClientSeed{ClientID: "api2", ClientSecret: "api2-secret", RedirectURIs: []string{"https://api2.test/cb"},
			APIScopes: []string{"read"}},
	)
}

// newAuth0 is a server with the Auth0 profile (block), the spec's clients
// and users, and the test API.
func newAuth0(t *testing.T, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		auth0Clients(c)
		if mutate != nil {
			mutate(c)
		}
	})
}

// auth0Authorize signs user in to web through /authorize with the
// parameters q (added to the code flow's own) in browser b, and returns the
// callback's parameters.
func (e *env) auth0Authorize(b *browser, user, pass string, q url.Values) url.Values {
	e.t.Helper()
	p := url.Values{"client_id": {"web"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"},
		"state": {"s"}, "nonce": {"n"}}
	for k, v := range q {
		p[k] = v
	}
	_, body := b.follow(b.get("/authorize?" + p.Encode()))
	res, _ := b.follow(b.password(body, user, pass))
	return callbackParams(e.t, res)
}

// auth0Flow signs user in to web with the parameters q and redeems the
// code at /oauth/token.
func (e *env) auth0Flow(user, pass string, q url.Values) map[string]any {
	e.t.Helper()
	cb := e.auth0Authorize(e.browser(), user, pass, q)
	if cb.Get("code") == "" {
		e.t.Fatalf("no code: %v", cb)
	}
	st, tok := e.tokenAt("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"https://app.test/callback"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token at /oauth/token for %s: %d %v", user, st, tok)
	}
	return tok
}

// iss is the Auth0 issuer of e: the configured issuer with a slash.
func (e *env) auth0Iss() string { return e.ts.URL + "/" }

// signedAccessToken is an access token signed by e's current key with
// these claims (and the times filled in).
func (e *env) signedAccessToken(claims map[string]any) string {
	e.t.Helper()
	now := time.Now()
	claims["iat"], claims["nbf"], claims["exp"] = now.Unix(), now.Unix(), now.Add(time.Hour).Unix()
	tok, err := e.srv.keys().set.SignAlg(jose.RS256, claims, "at+jwt")
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func TestAuth0Issuer(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Profile with no settings
	if d := e.discovery("/.well-known/openid-configuration"); d["issuer"] != e.auth0Iss() {
		t.Errorf("discovery issuer %v", d["issuer"])
	}

	// Spec: emulation-profiles / Code flow tokens
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})
	if iss := e.claimsOf(tok, "id_token")["iss"]; iss != e.auth0Iss() {
		t.Errorf("ID token iss %v", iss)
	}

	// Spec: emulation-profiles / Issuer without the slash refused
	plain := e.signedAccessToken(map[string]any{"iss": e.ts.URL, "sub": "auth0|u-alice", "client_id": "web", "azp": "web",
		"aud": []string{"api", e.auth0Iss() + "userinfo"}, "scope": "openid"})
	if st, out := e.userinfo(plain); st != 401 || out["error"] != "invalid_token" {
		t.Errorf("userinfo with the issuer without the slash: %d %v", st, out)
	}
}

func TestAuth0Discovery(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Discovery under the profile
	e := newAuth0(t, auth0Block+`"device_flow": {"enabled": true},`, nil)
	d := e.discovery("/.well-known/openid-configuration")
	base := e.ts.URL
	for k, want := range map[string]string{
		"issuer": base + "/", "token_endpoint": base + "/oauth/token", "jwks_uri": base + "/.well-known/jwks.json",
		"revocation_endpoint": base + "/oauth/revoke", "end_session_endpoint": base + "/oidc/logout",
		"device_authorization_endpoint": base + "/oauth/device/code", "pushed_authorization_request_endpoint": base + "/oauth/par",
		"authorization_endpoint": base + "/authorize", "userinfo_endpoint": base + "/userinfo",
	} {
		if d[k] != want {
			t.Errorf("discovery %s = %v, want %s", k, d[k], want)
		}
	}
}

// TestProfileDiscoveryKeepsIssuer checks that no profile's discovery hook
// changes the issuer: it may change only endpoint URLs.
func TestProfileDiscoveryKeepsIssuer(t *testing.T) {
	t.Parallel()
	for name, extra := range profileSamples {
		srv, err := profileServer(t, extra+`"device_flow": {"enabled": true},`)
		if err != nil {
			t.Fatal(err)
		}
		doc := map[string]any{"issuer": "sentinel"}
		srv.profileDiscovery(doc)
		if doc["issuer"] != "sentinel" {
			t.Errorf("profile %s: discovery hook changed issuer to %v", name, doc["issuer"])
		}
	}
}

func TestAuth0Paths(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Key set at the Auth0 path
	_, a := e.browser().get("/.well-known/jwks.json")
	res, b := e.browser().get("/jwks")
	if res.StatusCode != 200 || a != b || !strings.Contains(a, `"keys"`) {
		t.Errorf("key sets differ:\n%s\n%s", a, b)
	}

	// Spec: emulation-profiles / IdPify's own paths unchanged
	cb := e.auth0Authorize(e.browser(), "alice", "alice-pass", url.Values{"scope": {"openid"}})
	st, tok := e.tokenAt("/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"https://app.test/callback"}}, "web", "web-secret")
	if st != 200 || e.claimsOf(tok, "id_token")["iss"] != e.auth0Iss() {
		t.Errorf("code at /token: %d %v", st, tok)
	}
}

// Characterisation: these paths were 404 before the profile existed.
func TestAuth0PathsWithoutProfile(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / No Auth0 paths without the profile
	e := newEnvJSON(t, `"emulate": {"profile": "none", "auth0": {"provider": "auth0"}},`, nil)
	if st := e.postStatus("/oauth/token"); st != 404 {
		t.Errorf("/oauth/token without the profile: %d", st)
	}
	for _, p := range []string{"/.well-known/jwks.json", "/v2/logout"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without the profile: %d", p, res.StatusCode)
		}
	}
	if d := e.discovery("/.well-known/openid-configuration"); d["issuer"] != e.ts.URL {
		t.Errorf("discovery issuer without the profile %v", d["issuer"])
	}
}

// postJSONAt posts body as JSON to path with optional HTTP Basic client
// authentication, and returns the status and the decoded answer.
func (e *env) postJSONAt(path, body string, prep func(*http.Request)) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if prep != nil {
		prep(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestAuth0JSONBody(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// The parsing half of Client credentials in JSON (the audience half is
	// in TestAuth0Audience): a refresh in JSON, with the client's
	// credentials in the body.
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid offline_access"}})
	rt, _ := tok["refresh_token"].(string)
	body := `{"grant_type": "refresh_token", "refresh_token": "` + rt + `", "client_id": "web", "client_secret": "web-secret"}`
	if st, out := e.postJSONAt("/oauth/token", body, nil); st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh in JSON: %d %v", st, out)
	}
	// A JSON content type with parameters is JSON too.
	st, out := e.postJSONAt("/oauth/revoke", `{"token": "x", "client_id": "web", "client_secret": "web-secret"}`,
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") })
	if st != 200 {
		t.Errorf("revocation in JSON: %d %v", st, out)
	}

	// Spec: emulation-profiles / Null values in JSON
	// (auth0-python sends "organization": null in client credentials)
	st, out = e.postJSONAt("/oauth/token", `{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "audience": "api", "organization": null}`, nil)
	if st != 200 {
		t.Errorf("null value: %d %v", st, out)
	}
	if v, err := decodeJSONForm(strings.NewReader(`{"a": null, "b": "x"}`)); err != nil || v.Has("a") || v.Get("b") != "x" {
		t.Errorf("null value decoded as %v, %v", v, err)
	}

	// Spec: emulation-profiles / Malformed JSON
	for _, bad := range []string{
		`[{"grant_type": "client_credentials"}]`,
		`{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "expires": 5}`,
		`{"grant_type": "client_credentials", "client_id": "web", "client_id": "api", "client_secret": "web-secret"}`,
		`{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "audience": "api", "x": true}`,
		`{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "audience": "api", "x": {}}`,
		`{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "audience": "api", "x": null, "x": "y"}`,
		`{"grant_type": "client_credentials", "client_id": "web"`,
		`{"grant_type": "client_credentials"} {}`,
		`"client_credentials"`,
	} {
		if st, out := e.postJSONAt("/oauth/token", bad, nil); st != 400 || out["error"] != "invalid_request" {
			t.Errorf("%s: %d %v", bad, st, out)
		}
	}

	// Spec: emulation-profiles / JSON at IdPify's own path
	cc := `{"grant_type": "client_credentials", "client_id": "web", "client_secret": "web-secret", "audience": "api"}`
	plain := newEnvJSON(t, "", nil)
	for name, x := range map[string]*env{"profile": e, "no profile": plain} {
		if st, out := x.postJSONAt("/token", cc, nil); st != 401 || out["error"] != "invalid_client" {
			t.Errorf("JSON at /token, %s: %d %v", name, st, out)
		}
	}
}

func TestAuth0SubjectHooks(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0With(`"provider": "google-oauth2"`), func(c *config.Config) {
		c.Users = append(c.Users, config.UserSeed{ID: "a|b", Username: "carol", Password: "carol-pass"})
	})
	s := e.srv
	if got := s.subjectOf("u-alice"); got != "google-oauth2|u-alice" {
		t.Errorf("subject of u-alice: %s", got)
	}
	if u, err := s.userBySubject("google-oauth2|u-alice"); err != nil || u.Username != "alice" {
		t.Errorf("google-oauth2|u-alice: %v %v", u, err)
	}
	// A user ID with a bar: only the configured prefix is stripped.
	if got := s.subjectOf("a|b"); got != "google-oauth2|a|b" {
		t.Errorf("subject of a|b: %s", got)
	}
	if u, err := s.userBySubject("google-oauth2|a|b"); err != nil || u.Username != "carol" {
		t.Errorf("google-oauth2|a|b: %v %v", u, err)
	}
	for _, sub := range []string{"u-alice", "auth0|u-alice", "google-oauth2|", "google-oauth2u-alice", "google-oauth2|nobody", "a|b"} {
		if u, err := s.userBySubject(sub); err == nil {
			t.Errorf("%q found %s", sub, u.Username)
		}
	}
	if got := newAuth0(t, auth0Block, nil).srv.subjectOf("u-alice"); got != "auth0|u-alice" {
		t.Errorf("default provider: %s", got)
	}
}

func TestAuth0Subjects(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / User and app subjects
	e := newAuth0(t, auth0With(`"provider": "google-oauth2"`), nil)
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})
	if sub := e.claimsOf(tok, "id_token")["sub"]; sub != "google-oauth2|u-alice" {
		t.Errorf("ID token sub %v", sub)
	}
	st, cc := e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, cc)
	}
	if sub := e.claimsOf(cc, "access_token")["sub"]; sub != "web@clients" {
		t.Errorf("app-only sub %v", sub)
	}

	// Spec: emulation-profiles / Wrong prefix finds no user
	d := newAuth0(t, auth0Block, nil)
	for _, sub := range []string{"u-alice", "google-oauth2|u-alice"} {
		at := d.signedAccessToken(map[string]any{"iss": d.auth0Iss(), "sub": sub, "client_id": "web", "azp": "web",
			"aud": []string{"api", d.auth0Iss() + "userinfo"}, "scope": "openid"})
		if st, out := d.userinfo(at); st != 401 || out["error"] != "invalid_token" {
			t.Errorf("userinfo for sub %s: %d %v", sub, st, out)
		}
	}
	// The right prefix finds alice.
	at := d.signedAccessToken(map[string]any{"iss": d.auth0Iss(), "sub": "auth0|u-alice", "client_id": "web", "azp": "web",
		"aud": []string{"api", d.auth0Iss() + "userinfo"}, "scope": "openid"})
	if st, out := d.userinfo(at); st != 200 || out["sub"] != "auth0|u-alice" {
		t.Errorf("userinfo for auth0|u-alice: %d %v", st, out)
	}
}

// userinfoAud is the aud of an access token for an API that is also good
// at userinfo.
func (e *env) userinfoAud(api string) string {
	return jsonOf([]string{api, e.auth0Iss() + "userinfo"})
}

func TestAuth0AudienceHook(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)
	d := newAuth0(t, auth0Block, auth0DefaultAPI)
	web, _ := e.srv.store.Client("web")
	alice := e.user("alice")
	for _, c := range []struct {
		name                   string
		srv                    *Server
		audience, scope, grant string
		user                   bool
		wantAPI, wantScope     string
		wantByAudience         bool
		wantStatus             int
		wantCode, wantDescPart string
	}{
		{name: "explicit audience", srv: e.srv, audience: "api", scope: "openid profile read:messages delete:everything groups", grant: "authorization_code", user: true,
			wantAPI: "api", wantScope: "openid profile read:messages", wantByAudience: true},
		{name: "IdPify API scope", srv: e.srv, scope: "openid api://api/read:messages", grant: "authorization_code", user: true,
			wantAPI: "api", wantScope: "openid api://api/read:messages"},
		{name: "default audience", srv: d.srv, scope: "openid", grant: "authorization_code", user: true,
			wantAPI: "api", wantScope: "openid", wantByAudience: true},
		{name: "explicit audience wins over the default", srv: d.srv, audience: "api2", grant: "client_credentials",
			wantAPI: "api2", wantScope: "read", wantByAudience: true},
		{name: "no default on refresh", srv: d.srv, scope: "openid offline_access", grant: "refresh_token", user: true,
			wantScope: "openid offline_access"},
		{name: "both forms", srv: e.srv, audience: "api", scope: "openid api://api/read:messages", grant: "authorization_code",
			wantStatus: 400, wantCode: "invalid_scope", wantDescPart: "api://api/read:messages"},
		{name: "unknown audience", srv: e.srv, audience: "https://nothing.test/", scope: "openid", grant: "authorization_code",
			wantStatus: 403, wantCode: "access_denied", wantDescPart: "Service not found: https://nothing.test/"},
		{name: "client without API scopes", srv: e.srv, audience: "web", grant: "client_credentials",
			wantStatus: 403, wantCode: "access_denied", wantDescPart: "Service not found: web"},
		{name: "all scopes for client credentials", srv: e.srv, audience: "api", grant: "client_credentials",
			wantAPI: "api", wantScope: "read:messages write:messages", wantByAudience: true},
		{name: "all scopes for the password grant", srv: e.srv, audience: "api", scope: "openid", grant: "password", user: true,
			wantAPI: "api", wantScope: "openid read:messages write:messages", wantByAudience: true},
		{name: "request order", srv: e.srv, audience: "api", scope: "write:messages openid read:messages", grant: "authorization_code", user: true,
			wantAPI: "api", wantScope: "write:messages openid read:messages", wantByAudience: true},
		{name: "no API for a user", srv: e.srv, scope: "openid email read:messages groups", grant: "authorization_code", user: true,
			wantScope: "openid email"},
		{name: "no API for client credentials", srv: e.srv, grant: "client_credentials",
			wantStatus: 403, wantCode: "access_denied", wantDescPart: "audience"},
	} {
		r := apiRequest{audience: c.audience, scope: c.scope, grant: c.grant, client: web}
		if c.user {
			r.user = alice
		}
		target, scope, oerr := c.srv.apiFor(r)
		switch {
		case c.wantCode != "":
			if oerr == nil || oerr.status != c.wantStatus || oerr.code != c.wantCode || !strings.Contains(oerr.desc, c.wantDescPart) {
				t.Errorf("%s: error %+v", c.name, oerr)
			}
		case oerr != nil:
			t.Errorf("%s: %+v", c.name, oerr)
		case c.wantAPI == "" && target != nil, c.wantAPI != "" && (target == nil || target.Client.ID != c.wantAPI || target.ByAudience != c.wantByAudience):
			t.Errorf("%s: target %+v", c.name, target)
		case scope != c.wantScope:
			t.Errorf("%s: scope %q, want %q", c.name, scope, c.wantScope)
		}
	}
}

func TestAuth0Audience(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Code flow with an audience
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid profile read:messages delete:everything"}})
	at := e.claimsOf(tok, "access_token")
	if jsonOf(at["aud"]) != e.userinfoAud("api") || at["scope"] != "openid profile read:messages" || at["azp"] != "web" {
		t.Errorf("access token: aud %v, scope %v, azp %v", at["aud"], at["scope"], at["azp"])
	}
	if aud := e.claimsOf(tok, "id_token")["aud"]; aud != "web" {
		t.Errorf("ID token aud %v", aud)
	}
	if tok["scope"] != "openid profile read:messages" {
		t.Errorf("response scope %v", tok["scope"])
	}

	// Spec: emulation-profiles / Audience without openid
	st, cc := e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api"}, "scope": {"read:messages"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, cc)
	}
	if at := e.claimsOf(cc, "access_token"); at["aud"] != "api" || at["scope"] != "read:messages" {
		t.Errorf("client credentials token: aud %v, scope %v", at["aud"], at["scope"])
	}

	// Spec: emulation-profiles / Unknown audience at the authorization endpoint
	b := e.browser()
	res, _ := b.get("/authorize?" + url.Values{"client_id": {"web"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"},
		"scope": {"openid"}, "audience": {"https://nothing.test/"}}.Encode())
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "https://app.test/callback?") {
		t.Fatalf("unknown audience: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if cb := callbackParams(t, res); cb.Get("error") != "access_denied" || cb.Get("error_description") != "Service not found: https://nothing.test/" {
		t.Errorf("unknown audience callback %v", cb)
	}

	// Spec: emulation-profiles / Unknown audience at the token endpoint
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"web"}}, "web", "web-secret")
	if st != 403 || out["error"] != "access_denied" || out["error_description"] != "Service not found: web" {
		t.Errorf("audience web: %d %v", st, out)
	}

	// Spec: emulation-profiles / Audience and an IdPify API scope together
	res, _ = e.browser().get("/authorize?" + url.Values{"client_id": {"web"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"},
		"scope": {"openid api://api/read:messages"}, "audience": {"api"}}.Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_scope" || !strings.Contains(cb.Get("error_description"), "audience") ||
		!strings.Contains(cb.Get("error_description"), "api://api/read:messages") {
		t.Errorf("both forms: %v", cb)
	}

	// Spec: emulation-profiles / Userinfo maps the subject back
	tok = e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid"}})
	if st, out := e.userinfo(tok["access_token"].(string)); st != 200 || out["sub"] != "auth0|u-alice" {
		t.Errorf("userinfo: %d %v", st, out)
	}

	// Spec: emulation-profiles / Client credentials in JSON
	st, out = e.postJSONAt("/oauth/token", `{"grant_type":"client_credentials","client_id":"web","client_secret":"web-secret","audience":"api"}`, nil)
	if st != 200 {
		t.Fatalf("client credentials in JSON: %d %v", st, out)
	}
	if aud := e.claimsOf(out, "access_token")["aud"]; aud != "api" {
		t.Errorf("client credentials in JSON: aud %v", aud)
	}
}

func TestAuth0AudienceGrants(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Device flow and test API with an audience
	e := newAuth0(t, auth0Block, withDevice)
	st, dc := e.tokenAt("/oauth/device/code", url.Values{"client_id": {"cli"}, "scope": {"openid"}, "audience": {"api"}}, "", "")
	if st != 200 {
		t.Fatalf("device code: %d %v", st, dc)
	}
	e.approveDirect(dc["device_code"].(string))
	st, tok := e.tokenAt("/oauth/token", url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {dc["device_code"].(string)}}, "", "")
	if st != 200 || jsonOf(e.claimsOf(tok, "access_token")["aud"]) != e.userinfoAud("api") {
		t.Errorf("device token: %d %v", st, tok)
	}
	if st, out := e.tokenAt("/oauth/device/code", url.Values{"client_id": {"cli"}, "audience": {"nothing"}}, "", ""); st != 403 || out["error"] != "access_denied" {
		t.Errorf("device code for an unknown audience: %d %v", st, out)
	}
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "openid", "audience": "api"}`)
	tok = map[string]any{}
	json.Unmarshal([]byte(raw), &tok)
	if st != 200 || jsonOf(e.claimsOf(tok, "access_token")["aud"]) != e.userinfoAud("api") {
		t.Errorf("test API token: %d %s", st, raw)
	}
	// Without the profile the test API refuses audience, which it would
	// ignore.
	if st, raw := newEnvCfg(t, withAPI).testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "audience": "api"}`); st != 400 {
		t.Errorf("test API audience without the profile: %d %s", st, raw)
	}

	// Spec: emulation-profiles / Default audience applied
	d := newAuth0(t, auth0Block, auth0DefaultAPI)
	tok = d.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})
	if aud := d.claimsOf(tok, "access_token")["aud"]; jsonOf(aud) != d.userinfoAud("api") {
		t.Errorf("default audience: aud %v", aud)
	}

	// Spec: emulation-profiles / Explicit audience wins
	st, cc := d.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api2"}}, "web", "web-secret")
	if st != 200 || d.claimsOf(cc, "access_token")["aud"] != "api2" {
		t.Errorf("explicit audience: %d %v", st, cc)
	}

	// Spec: emulation-profiles / No audience
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
	if st != 403 || out["error"] != "access_denied" || !strings.Contains(out["error_description"].(string), "audience") {
		t.Errorf("client credentials without an audience: %d %v", st, out)
	}

	// Spec: emulation-profiles / All scopes when none are requested
	st, cc = e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api"}}, "web", "web-secret")
	if at := e.claimsOf(cc, "access_token"); st != 200 || at["scope"] != "read:messages write:messages" || at["gty"] != "client-credentials" {
		t.Errorf("all scopes: %d %v", st, at)
	}
}

func TestAuth0OpaqueToken(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Opaque token for userinfo
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid email"}})
	at, _ := tok["access_token"].(string)
	if at == "" || strings.Contains(at, ".") {
		t.Fatalf("access token %q is not opaque", at)
	}
	if h := e.claimsOf(tok, "id_token")["at_hash"]; h != jose.HalfHash(jose.RS256, at) {
		t.Errorf("at_hash %v does not match the opaque token", h)
	}
	if st, out := e.userinfo(at); st != 200 || out["sub"] != "auth0|u-alice" || out["email"] != "alice@x.test" {
		t.Errorf("userinfo with the opaque token: %d %v", st, out)
	}
	// Introspection knows it.
	if st, out := e.tokenAt("/introspect", url.Values{"token": {at}}, "web", "web-secret"); st != 200 || out["active"] != true ||
		out["sub"] != "auth0|u-alice" || out["scope"] != "openid email" || out["client_id"] != "web" {
		t.Errorf("introspection of the opaque token: %d %v", st, out)
	}
	// It is no subject token for an exchange: it is not a JWT.
	if _, err := e.srv.verifyAccessToken(at); err == nil {
		t.Error("the opaque token verified as a JWT")
	}

	// Spec: emulation-profiles / Opaque token after reset and revocation
	if st, _ := e.tokenAt("/oauth/revoke", url.Values{"token": {at}}, "web", "web-secret"); st != 200 {
		t.Errorf("revocation: %d", st)
	}
	if st, out := e.userinfo(at); st != 401 || out["error"] != "invalid_token" {
		t.Errorf("userinfo after revocation: %d %v", st, out)
	}
	at = e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})["access_token"].(string)
	if st, raw := e.testAPI("/test/reset", apiKey, ""); st != 200 && st != 204 {
		t.Fatalf("reset: %d %s", st, raw)
	}
	if st, out := e.userinfo(at); st != 401 || out["error"] != "invalid_token" {
		t.Errorf("userinfo after reset: %d %v", st, out)
	}
	if st, out := e.tokenAt("/introspect", url.Values{"token": {at}}, "web", "web-secret"); st != 200 || out["active"] != false {
		t.Errorf("introspection after reset: %d %v", st, out)
	}

	// Spec: emulation-profiles / API token without openid at userinfo
	tok = e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"read:messages"}})
	if st, out := e.userinfo(tok["access_token"].(string)); st != 401 || out["error"] != "invalid_token" {
		t.Errorf("userinfo with an API token without openid: %d %v", st, out)
	}
}

func TestAuth0Refresh(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Refresh keeps the API and sets gty
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid offline_access read:messages"}})
	if gty, ok := e.claimsOf(tok, "access_token")["gty"]; ok {
		t.Errorf("code-flow access token has gty %v", gty)
	}
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	at := e.claimsOf(out, "access_token")
	if jsonOf(at["aud"]) != e.userinfoAud("api") || !strings.Contains(at["scope"].(string), "read:messages") || at["gty"] != "refresh_token" {
		t.Errorf("refreshed access token: aud %v, scope %v, gty %v", at["aud"], at["scope"], at["gty"])
	}
}

func TestAuth0OldRefreshGrant(t *testing.T) {
	t.Parallel()
	e, path := persistEnv(t, func(c *config.Config) {
		c.Emulate.Profile = config.ProfileAuth0
		auth0Clients(c)
	})
	// Spec: emulation-profiles / Refresh grant saved before this change
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	old := `{"version": 1, "sessions": {}, "refresh": {"old-refresh-token": {"value": {"ClientID": "web", "UserID": "u-alice",
		"Scope": "openid offline_access", "SID": "", "AuthTime": "2026-12-01T10:00:00Z", "AMR": ["pwd"]}, "expires": "` + exp + `"}}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	e.crashRestart(nil)
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"old-refresh-token"}}, "web", "web-secret")
	at, _ := out["access_token"].(string)
	if st != 200 || at == "" || strings.Contains(at, ".") {
		t.Fatalf("refresh of an old grant: %d %v", st, out)
	}
	if st, ui := e.userinfo(at); st != 200 || ui["sub"] != "auth0|u-alice" {
		t.Errorf("userinfo with the refreshed opaque token: %d %v", st, ui)
	}
}

// holds reports whether any claim of m holds the string v, alone or in an
// array.
func holds(m map[string]any, v string) string {
	for k, x := range m {
		if x == v || strings.Contains(jsonOf(x), `"`+v+`"`) {
			return k
		}
	}
	return ""
}

func TestAuth0ProfileClaims(t *testing.T) {
	t.Parallel()
	admins := func(claims map[string]any) func(*config.Config) {
		return func(c *config.Config) { c.Users[0].Groups, c.Users[0].Claims = []string{"admins"}, claims }
	}

	// Spec: emulation-profiles / Profile claims
	e := newAuth0(t, auth0With(`"groups_claim": "https://example.com/roles"`),
		admins(map[string]any{"https://example.com/tier": "gold", "picture": "https://img.test/a.png"}))
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid profile"}})
	id := e.claimsOf(tok, "id_token")
	updated, _ := id["updated_at"].(string)
	if _, err := time.Parse(time.RFC3339, updated); err != nil || !strings.HasSuffix(updated, "Z") {
		t.Errorf("updated_at %v", id["updated_at"])
	}
	if id["nickname"] != "alice" || id["picture"] != "https://img.test/a.png" || id["https://example.com/tier"] != "gold" ||
		jsonOf(id["https://example.com/roles"]) != `["admins"]` || id["groups"] != nil {
		t.Errorf("ID token: %v", id)
	}
	st, ui := e.userinfo(tok["access_token"].(string))
	if st != 200 || ui["nickname"] != "alice" || ui["updated_at"] != updated || jsonOf(ui["https://example.com/roles"]) != `["admins"]` || ui["groups"] != nil {
		t.Errorf("userinfo: %d %v", st, ui)
	}
	// JWT access tokens carry the groups claim too.
	tok = e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}, "audience": {"api"}})
	if at := e.claimsOf(tok, "access_token"); jsonOf(at["https://example.com/roles"]) != `["admins"]` {
		t.Errorf("access token: %v", at)
	}

	// Spec: emulation-profiles / Restricted custom claims dropped
	r := newAuth0(t, auth0Block, admins(map[string]any{"roles": []any{"x"}, "permissions": []any{"y"}, "org_id": "org_x", "gty": "x"}))
	tok = r.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid profile"}, "audience": {"api"}})
	id, at := r.claimsOf(tok, "id_token"), r.claimsOf(tok, "access_token")
	_, ui = r.userinfo(tok["access_token"].(string))
	for name, m := range map[string]map[string]any{"ID token": id, "userinfo": ui, "access token": at} {
		for _, k := range []string{"roles", "permissions", "org_id", "gty"} {
			if v, ok := m[k]; ok {
				t.Errorf("%s has %s %v", name, k, v)
			}
		}
	}

	// Spec: emulation-profiles / Groups without a groups claim
	g := newAuth0(t, auth0Block, admins(nil))
	tok = g.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid profile groups"}})
	_, ui = g.userinfo(tok["access_token"].(string))
	for name, m := range map[string]map[string]any{"ID token": g.claimsOf(tok, "id_token"), "userinfo": ui} {
		if k := holds(m, "admins"); k != "" {
			t.Errorf("%s holds admins in %s", name, k)
		}
	}
}

// auth0RBAC sets rbac for api: group readers grants read:messages.
func auth0RBAC(add bool) func(*config.Config) {
	return func(c *config.Config) {
		c.Emulate.Auth0.RBAC = map[string]config.Auth0RBAC{"api": {AddPermissions: add, Roles: map[string][]string{"readers": {"read:messages"}}}}
		c.Users[0].Groups = []string{"readers"}
	}
}

func TestAuth0RBAC(t *testing.T) {
	t.Parallel()
	q := url.Values{"audience": {"api"}, "scope": {"openid read:messages write:messages"}}

	// Spec: emulation-profiles / Permissions from groups
	e := newAuth0(t, auth0Block, auth0RBAC(true))
	at := e.claimsOf(e.auth0Flow("alice", "alice-pass", q), "access_token")
	if at["scope"] != "openid read:messages" || jsonOf(at["permissions"]) != `["read:messages"]` {
		t.Errorf("alice: scope %v, permissions %v", at["scope"], at["permissions"])
	}

	// Spec: emulation-profiles / User without roles
	at = e.claimsOf(e.auth0Flow("bob", "bob-pass", q), "access_token")
	if at["scope"] != "openid" || jsonOf(at["permissions"]) != `[]` {
		t.Errorf("bob: scope %v, permissions %v", at["scope"], at["permissions"])
	}

	// Spec: emulation-profiles / Permissions not added
	n := newAuth0(t, auth0Block, auth0RBAC(false))
	at = n.claimsOf(n.auth0Flow("alice", "alice-pass", q), "access_token")
	if _, ok := at["permissions"]; ok || at["scope"] != "openid read:messages" {
		t.Errorf("without add_permissions: scope %v, permissions %v", at["scope"], at["permissions"])
	}
	// An API without rbac is not limited.
	st, cc := n.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api2"}}, "web", "web-secret")
	if st != 200 || n.claimsOf(cc, "access_token")["scope"] != "read" {
		t.Errorf("api2: %d %v", st, cc)
	}
	// Client credentials are not limited by roles, and get no permissions.
	st, cc = e.tokenAt("/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api"}}, "web", "web-secret")
	if at := e.claimsOf(cc, "access_token"); st != 200 || at["scope"] != "read:messages write:messages" || at["permissions"] != nil {
		t.Errorf("client credentials under rbac: %d %v", st, at)
	}
}

// auth0Acme is organization org_abc123, named acme, with member alice.
func auth0Acme(names bool) string {
	return auth0With(`"organization_names": ` + map[bool]string{true: "true", false: "false"}[names] +
		`, "organizations": [{"id": "org_abc123", "name": "acme", "members": ["alice"]}]`)
}

// authorizeError sends web's authorization request with q in a new browser
// and returns the error redirect's parameters (before any sign-in).
func (e *env) authorizeError(q url.Values) url.Values {
	e.t.Helper()
	p := url.Values{"client_id": {"web"}, "redirect_uri": {"https://app.test/callback"}, "response_type": {"code"}, "scope": {"openid"}}
	for k, v := range q {
		p[k] = v
	}
	res, _ := e.browser().get("/authorize?" + p.Encode())
	return callbackParams(e.t, res)
}

func TestAuth0Organizations(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Acme(true), nil)

	// Spec: emulation-profiles / Sign-in through an organization
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"organization": {"acme"}, "audience": {"api"}, "scope": {"openid offline_access"}})
	for _, k := range []string{"id_token", "access_token"} {
		if c := e.claimsOf(tok, k); c["org_id"] != "org_abc123" || c["org_name"] != "acme" {
			t.Errorf("%s: org_id %v, org_name %v", k, c["org_id"], c["org_name"])
		}
	}
	// The organization is kept on refresh.
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok["refresh_token"].(string)}}, "web", "web-secret")
	if st != 200 || e.claimsOf(out, "access_token")["org_id"] != "org_abc123" || e.claimsOf(out, "id_token")["org_id"] != "org_abc123" {
		t.Errorf("refresh: %d %v", st, out)
	}
	// By ID too, and an unknown one is refused before sign-in.
	if c := e.claimsOf(e.auth0Flow("alice", "alice-pass", url.Values{"organization": {"org_abc123"}, "scope": {"openid"}}), "id_token"); c["org_id"] != "org_abc123" {
		t.Errorf("by ID: %v", c["org_id"])
	}
	if cb := e.authorizeError(url.Values{"organization": {"org_nothing"}}); cb.Get("error") != "invalid_request" || !strings.Contains(cb.Get("error_description"), "organization") {
		t.Errorf("unknown organization: %v", cb)
	}

	// Spec: emulation-profiles / Names not enabled
	n := newAuth0(t, auth0Acme(false), nil)
	if cb := n.authorizeError(url.Values{"organization": {"acme"}}); cb.Get("error") != "invalid_request" || !strings.Contains(cb.Get("error_description"), "organization") {
		t.Errorf("name without organization_names: %v", cb)
	}
	if c := n.claimsOf(n.auth0Flow("alice", "alice-pass", url.Values{"organization": {"org_abc123"}, "scope": {"openid"}}), "id_token"); c["org_id"] != "org_abc123" || c["org_name"] != nil {
		t.Errorf("without names: org_id %v, org_name %v", c["org_id"], c["org_name"])
	}

	// Spec: emulation-profiles / Not a member
	cb := e.auth0Authorize(e.browser(), "bob", "bob-pass", url.Values{"organization": {"org_abc123"}, "scope": {"openid"}})
	if cb.Get("error") != "access_denied" || cb.Has("code") {
		t.Errorf("bob: %v", cb)
	}

	// Spec: emulation-profiles / No organization requested
	tok = e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}, "audience": {"api"}})
	for _, k := range []string{"id_token", "access_token"} {
		if c := e.claimsOf(tok, k); c["org_id"] != nil {
			t.Errorf("%s without an organization: org_id %v", k, c["org_id"])
		}
	}
	// Without the profile, organization is ignored, as before.
	if cb := newEnv(t).authorizeErrorPlain(); cb != "" {
		t.Errorf("without the profile: %s", cb)
	}
}

// authorizeErrorPlain sends a request with organization to a server
// without the profile and returns the error it gets, "" when it goes to
// sign-in.
func (e *env) authorizeErrorPlain() string {
	e.t.Helper()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "organization": {"nothing"}}
	res, _ := e.browser().get("/authorize?" + q.Encode())
	if loc := res.Header.Get("Location"); strings.Contains(loc, "error=") {
		return loc
	}
	return ""
}

func TestAuth0V2Logout(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Return to the app
	b := e.browserSignedIn("alice", "alice-pass")
	res, _ := b.get("/v2/logout?client_id=web&returnTo=https%3A%2F%2Fapp.test%2F")
	if res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusFound || res.Header.Get("Location") != "https://app.test/" || b.signedIn() {
		t.Errorf("returnTo: %d %q, signed in %v", res.StatusCode, res.Header.Get("Location"), b.signedIn())
	}

	// Spec: emulation-profiles / Client without returnTo
	b = e.browserSignedIn("alice", "alice-pass")
	if res, _ := b.get("/v2/logout?client_id=web"); res.Header.Get("Location") != "https://app.test/" || b.signedIn() {
		t.Errorf("client without returnTo: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: emulation-profiles / Tenant-level URL
	p := newAuth0(t, auth0With(`"allowed_logout_urls": ["https://portal.test/bye"]`), nil)
	b = p.browserSignedIn("alice", "alice-pass")
	if res, _ := b.get("/v2/logout?returnTo=https%3A%2F%2Fportal.test%2Fbye"); res.Header.Get("Location") != "https://portal.test/bye" || b.signedIn() {
		t.Errorf("tenant-level URL: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// Plain: no returnTo and no client_id is IdPify's signed-out page.
	b = p.browserSignedIn("alice", "alice-pass")
	if res, _ := b.get("/v2/logout"); res.StatusCode != 200 || res.Header.Get("Location") != "" || b.signedIn() {
		t.Errorf("plain: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: emulation-profiles / URL not allowed
	for _, q := range []string{"client_id=web&returnTo=https%3A%2F%2Fevil.test%2F", "returnTo=https%3A%2F%2Fapp.test%2F", "client_id=nothing&returnTo=https%3A%2F%2Fapp.test%2F"} {
		b := e.browserSignedIn("alice", "alice-pass")
		res, _ := b.get("/v2/logout?" + q)
		if res.StatusCode != 400 || res.Header.Get("Location") != "" || b.signedIn() {
			t.Errorf("%s: %d %q, signed in %v", q, res.StatusCode, res.Header.Get("Location"), b.signedIn())
		}
	}
}

func TestAuth0OIDCLogout(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)
	signedIn := func() (*browser, string) {
		b := e.browser()
		cb := e.auth0Authorize(b, "alice", "alice-pass", url.Values{"scope": {"openid"}})
		st, tok := e.tokenAt("/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
			"redirect_uri": {"https://app.test/callback"}}, "web", "web-secret")
		if st != 200 {
			t.Fatalf("token: %d %v", st, tok)
		}
		return b, tok["id_token"].(string)
	}

	// Spec: emulation-profiles / Logout with an ID token hint
	b, idt := signedIn()
	res, _ := b.get("/oidc/logout?" + url.Values{"id_token_hint": {idt}, "post_logout_redirect_uri": {"https://app.test/"}, "state": {"s1"}}.Encode())
	if res.Header.Get("Location") != "https://app.test/?state=s1" || b.signedIn() {
		t.Errorf("hint: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	// POST works, and logout_hint and federated are accepted.
	b, idt = signedIn()
	res, _ = b.post("/oidc/logout", url.Values{"id_token_hint": {idt}, "post_logout_redirect_uri": {"https://app.test/"}, "logout_hint": {"x"}, "federated": {""}})
	if res.Header.Get("Location") != "https://app.test/" || b.signedIn() {
		t.Errorf("POST: %d %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Spec: emulation-profiles / client_id disagrees with the hint
	b, idt = signedIn()
	res, body := b.get("/oidc/logout?" + url.Values{"id_token_hint": {idt}, "client_id": {"other"}, "post_logout_redirect_uri": {"https://app.test/"}}.Encode())
	if res.StatusCode != 400 || !strings.Contains(body, "client_id") || !b.signedIn() {
		t.Errorf("client_id other: %d, signed in %v", res.StatusCode, b.signedIn())
	}

	// Spec: emulation-profiles / Tenant-level URL without a client
	b, _ = signedIn()
	res, _ = b.get("/oidc/logout?post_logout_redirect_uri=https%3A%2F%2Fapp.test%2F")
	if res.StatusCode != 400 || res.Header.Get("Location") != "" || b.signedIn() {
		t.Errorf("no client: %d %q, signed in %v", res.StatusCode, res.Header.Get("Location"), b.signedIn())
	}
	p := newAuth0(t, auth0With(`"allowed_logout_urls": ["https://portal.test/bye"]`), nil)
	b = p.browserSignedIn("alice", "alice-pass")
	if res, _ := b.get("/oidc/logout?post_logout_redirect_uri=https%3A%2F%2Fportal.test%2Fbye&state=s2"); res.Header.Get("Location") != "https://portal.test/bye?state=s2" {
		t.Errorf("tenant list: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
}

// CORS at the Auth0 paths is the shared CORS handling (oauth-clients), reached through
// the routes' aliases: this test passed as soon as the routes existed.
func TestAuth0CORS(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, nil)

	// Spec: emulation-profiles / Preflight and token request from the app's origin
	st, h := e.preflight("/oauth/token", "https://app.test", "POST", "content-type, auth0-client")
	if st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || !hasToken(h, "Access-Control-Allow-Methods", "POST") ||
		h.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("preflight: %d %v", st, h)
	}
	cb := e.auth0Authorize(e.browser(), "alice", "alice-pass", url.Values{"scope": {"openid"}})
	st, h, out := e.call("POST", "/oauth/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"https://app.test/callback"}}, origin("https://app.test", basic("web", "web-secret")))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || h.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("exchange: %d %v %v", st, h, out)
	}

	// Spec: emulation-profiles / Unknown origin
	st, h, out = e.call("POST", "/oauth/token", url.Values{"grant_type": {"client_credentials"}, "audience": {"api"}},
		origin("https://evil.test", basic("web", "web-secret")))
	if st != 400 || out["error"] != "invalid_request" || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unknown origin: %d %v %v", st, h, out)
	}

	// Spec: emulation-profiles / Key set at the Auth0 path from any origin
	st, h, _ = e.call("GET", "/.well-known/jwks.json", nil, origin("https://anything.test"))
	if st != 200 || h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("key set: %d %v", st, h)
	}

	// Spec: emulation-profiles / No CORS on the logout paths
	for _, p := range []string{"/v2/logout", "/oidc/logout"} {
		_, h, _ := e.call("GET", p, nil, origin("https://app.test"))
		noCORS(t, p, h)
		st, h := e.preflight(p, "https://app.test", "GET", "")
		noCORS(t, p+" preflight", h)
		if st == 204 {
			t.Errorf("%s preflight: 204", p)
		}
	}
	// The revocation and device paths answer CORS too.
	d := newAuth0(t, auth0Block, withDevice)
	for _, p := range []string{"/oauth/revoke", "/oauth/device/code", "/oauth/par"} {
		if st, h := d.preflight(p, "https://app.test", "POST", ""); st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" {
			t.Errorf("%s preflight: %d %v", p, st, h)
		}
	}
}

func TestAuth0Faults(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Missing audience
	e := newAuth0(t, auth0Block, nil)
	e.setClientFault("web", faultAuth0MissingAudience)
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid read:messages"}})
	at := e.claimsOf(tok, "access_token") // a JWT, verified
	if at["aud"] != e.auth0Iss()+"userinfo" || audienceHas(at["aud"], []string{"api"}) {
		t.Errorf("missing audience: aud %v", at["aud"])
	}
	// Also without an audience the token is that JWT, not an opaque one.
	if at := e.claimsOf(e.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}}), "access_token"); at["aud"] != e.auth0Iss()+"userinfo" {
		t.Errorf("missing audience without an audience: aud %v", at["aud"])
	}

	// Spec: emulation-profiles / Missing permission
	p := newAuth0(t, auth0Block, auth0RBAC(true))
	p.setClientFault("web", faultAuth0MissingPermission)
	at = p.claimsOf(p.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid read:messages"}}), "access_token")
	if at["scope"] != "openid" || jsonOf(at["permissions"]) != `[]` {
		t.Errorf("missing permission: scope %v, permissions %v", at["scope"], at["permissions"])
	}

	// Spec: emulation-profiles / Wrong organization
	o := newAuth0(t, auth0Acme(true), nil)
	o.setClientFault("web", faultAuth0WrongOrg)
	tok = o.auth0Flow("alice", "alice-pass", url.Values{"organization": {"org_abc123"}, "scope": {"openid"}})
	id := o.claimsOf(tok, "id_token")
	if org, _ := id["org_id"].(string); org == "org_abc123" || !strings.HasPrefix(org, "org_") || id["org_name"] == "acme" || id["org_name"] == nil {
		t.Errorf("wrong organization: org_id %v, org_name %v", id["org_id"], id["org_name"])
	}
	// Without an organization the fault adds none.
	if id := o.claimsOf(o.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}}), "id_token"); id["org_id"] != nil {
		t.Errorf("wrong organization without one: %v", id["org_id"])
	}

	// Spec: emulation-profiles / Profile fault without the profile (Auth0)
	// (the config half is TestAuth0FaultNeedsProfile in internal/config)
	plain := newEnv(t)
	a, csrf := plain.signIn("admin", "admin-pass")
	form := url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "post_logout_redirect_uris": {"http://app.test/"}, "mfa": {"optional"}, "fault": {faultAuth0WrongOrg}}
	if res, _ := a.post("/admin/clients/web", form); res.StatusCode != 400 {
		t.Errorf("save with auth0_wrong_org without the profile: %d", res.StatusCode)
	}
	if _, page := a.get("/admin/clients/web"); strings.Contains(page, "auth0_") {
		t.Error("client page without the profile offers an Auth0 fault")
	}
	ea, _ := e.signIn("admin", "admin-pass")
	if _, page := ea.get("/admin/clients/web"); !strings.Contains(page, `value="auth0_missing_audience"`) || !strings.Contains(page, `value="auth0_wrong_org"`) {
		t.Error("client page under the profile does not offer the Auth0 faults")
	}
	// A stored Auth0 fault does nothing under another profile.
	plain.setClientFault("web", faultAuth0MissingAudience)
	_, ptok := plain.codeFlow("/authorize", "/token", "openid")
	if aud := plain.claimsOf(ptok, "access_token")["aud"]; aud != "web" {
		t.Errorf("auth0_missing_audience without the profile: aud %v", aud)
	}
}

func TestAuth0ExistingFaults(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Wrong audience replaces the array
	e := newAuth0(t, auth0Block, nil)
	e.setClientFault("web", faultWrongAudience)
	tok := e.auth0Flow("alice", "alice-pass", url.Values{"audience": {"api"}, "scope": {"openid"}})
	if at, id := e.claimsOf(tok, "access_token"), e.claimsOf(tok, "id_token"); at["aud"] != "urn:idpify:wrong-audience" || id["aud"] != "urn:idpify:wrong-audience" {
		t.Errorf("wrong audience: access token %v, ID token %v", at["aud"], id["aud"])
	}

	// Spec: emulation-profiles / Expired opaque token
	x := newAuth0(t, auth0Block, nil)
	x.setClientFault("web", faultExpired)
	tok = x.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})
	at, _ := tok["access_token"].(string)
	if strings.Contains(at, ".") {
		t.Fatalf("expired: access token %q is not opaque", at)
	}
	if st, out := x.userinfo(at); st != 401 || out["error"] != "invalid_token" {
		t.Errorf("userinfo with the expired opaque token: %d %v", st, out)
	}
	_, idc, err := x.srv.keys().set.Verify(tok["id_token"].(string))
	if exp, _ := idc["exp"].(float64); err != nil || int64(exp) >= time.Now().Unix() {
		t.Errorf("expired: ID token exp %v, %v", idc["exp"], err)
	}

	// Spec: emulation-profiles / Bad signature with an opaque access token
	b := newAuth0(t, auth0Block, nil)
	b.setClientFault("web", faultBadSignature)
	tok = b.auth0Flow("alice", "alice-pass", url.Values{"scope": {"openid"}})
	if b.verifiesWithJWKS(tok["id_token"].(string)) {
		t.Error("bad signature: the ID token verifies")
	}
	if st, out := b.userinfo(tok["access_token"].(string)); st != 200 {
		t.Errorf("bad signature: userinfo with the opaque token: %d %v", st, out)
	}
}

func TestAuth0Overview(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Acme(true), auth0DefaultAPI)

	// Spec: emulation-profiles / Overview rows (Auth0)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Auth0" {
		t.Errorf("Instance card row: %v", m)
	}
	host := strings.TrimPrefix(e.ts.URL, "http://")
	for _, want := range []string{"Auth0 domain", "<code>" + host + "</code>", "Auth0 issuer", "<code>" + e.ts.URL + "/</code>",
		"Auth0 discovery", "<code>" + e.ts.URL + "/.well-known/openid-configuration</code>", "Default audience", "<code>api</code>",
		"Organizations", "<code>1</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Auth0 profile lacks %s", want)
		}
	}
	// Without a default audience the row says so.
	if _, body := newAuth0(t, auth0Block, nil).browserSignedIn("admin", "admin-pass").get("/admin"); !strings.Contains(body, "<code>None</code>") {
		t.Error("overview without a default audience")
	}

	// Spec: emulation-profiles / Not an administrator (Auth0)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Auth0") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Auth0"))
	}
}
