package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Okta compatibility (openspec change emulate-okta).

// oktaBlock chooses the Okta profile with its default settings.
const oktaBlock = `"emulate": {"profile": "okta"},`

// oktaWith chooses the Okta profile with these settings (the members of
// emulate.okta).
func oktaWith(settings string) string {
	return `"emulate": {"profile": "okta", "okta": {` + settings + `}},`
}

// newOkta is a server with the Okta profile (block) and the test API.
func newOkta(t *testing.T, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		withAPI(c)
		c.Users[1].MFA, c.Users[1].TOTPSecret = "optional", "" // bob signs in with a password only
		if mutate != nil {
			mutate(c)
		}
	})
}

// oktaFlow signs user in to web through prefix/v1/authorize in a new
// browser and redeems the code at prefix/v1/token.
func (e *env) oktaFlow(prefix, user, pass, scope string) map[string]any {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	_, body := b.follow(b.get(prefix + "/v1/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, user, pass))
	cb := callbackParams(e.t, res)
	st, tok := e.tokenAt(prefix+"/v1/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token at %s for %s: %d %v", prefix, user, st, tok)
	}
	return tok
}

const oktaDefault = "/oauth2/default"

func TestOktaIssuer(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Default authorization server issuer
	e := newOkta(t, oktaBlock, nil)
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid")
	for _, k := range []string{"id_token", "access_token"} {
		if iss := e.claimsOf(tok, k)["iss"]; iss != e.ts.URL+oktaDefault {
			t.Errorf("%s iss %v", k, iss)
		}
	}

	// Spec: emulation-profiles / Token with the configured issuer refused
	now := time.Now()
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": "alice", "uid": "00uixa271s6x7qt8I0h7", "aud": "api://default",
		"cid": "web", "client_id": "web", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	if st, out := e.tokenAt(oktaDefault+"/v1/introspect", url.Values{"token": {plain}}, "web", "web-secret"); st != 200 || out["active"] != false {
		t.Errorf("introspection of a token with the configured issuer: %d %v", st, out)
	}

	// Spec: emulation-profiles / Org authorization server issuer
	o := newOkta(t, oktaWith(`"authorization_server": "org"`), nil)
	tok = o.oktaFlow("/oauth2", "alice", "alice-pass", "openid")
	if iss := o.claimsOf(tok, "id_token")["iss"]; iss != o.ts.URL {
		t.Errorf("org ID token iss %v", iss)
	}
}

// The org authorization server's routes pass the same checks as the
// route-table test's sample (which uses the default authorization server).
func TestOktaOrgRoutesLiteral(t *testing.T) {
	t.Parallel()
	srv, err := profileServer(t, oktaWith(`"authorization_server": "org"`)+`"device_flow": {"enabled": true}, "registration": {"enabled": true}, "test_mode": {"api_key": "`+apiKey+`"},`)
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range srv.profileRoutes() {
		_, path, _ := strings.Cut(rt.pattern, " ")
		if path == "" {
			path = rt.pattern
		}
		if strings.ContainsAny(rt.pattern, "{}") || !strings.HasPrefix(path, "/oauth2/v1/") {
			t.Errorf("org pattern %q", rt.pattern)
		}
		for _, own := range ownPrefixes {
			if strings.HasPrefix(path, own) {
				t.Errorf("org pattern %q is under IdPify's %s", rt.pattern, own)
			}
		}
	}
}

func TestOktaDiscovery(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)
	iss := e.ts.URL + oktaDefault

	// Spec: emulation-profiles / Discovery at the Okta path
	d := e.discovery(oktaDefault + "/.well-known/openid-configuration")
	for k, want := range map[string]string{
		"issuer": iss, "authorization_endpoint": iss + "/v1/authorize", "token_endpoint": iss + "/v1/token",
		"jwks_uri": iss + "/v1/keys", "end_session_endpoint": iss + "/v1/logout", "userinfo_endpoint": iss + "/v1/userinfo",
		"introspection_endpoint": iss + "/v1/introspect", "revocation_endpoint": iss + "/v1/revoke",
		"pushed_authorization_request_endpoint": iss + "/v1/par",
	} {
		if d[k] != want {
			t.Errorf("discovery %s = %v, want %s", k, d[k], want)
		}
	}

	// Spec: emulation-profiles / OAuth metadata at both Okta paths
	for _, p := range []string{"/.well-known/oauth-authorization-server" + oktaDefault, oktaDefault + "/.well-known/oauth-authorization-server"} {
		d := e.discovery(p)
		if d["issuer"] != iss || d["introspection_endpoint"] != iss+"/v1/introspect" {
			t.Errorf("%s: issuer %v, introspection_endpoint %v", p, d["issuer"], d["introspection_endpoint"])
		}
	}
	// Root discovery is unchanged.
	if d := e.discovery("/.well-known/openid-configuration"); d["issuer"] != iss || d["token_endpoint"] != e.ts.URL+"/token" {
		t.Errorf("root discovery: issuer %v, token_endpoint %v", d["issuer"], d["token_endpoint"])
	}
}

func TestOktaCodeFlowPaths(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, func(c *config.Config) { c.Clients[1].MFA = "optional" })

	// Spec: emulation-profiles / Code flow at the Okta paths
	b := e.browser()
	verifier := strings.Repeat("v", 43)
	q := url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"s"}, "nonce": {"n"}, "code_challenge": {verifier}, "code_challenge_method": {"plain"}}
	_, body := b.follow(b.get(oktaDefault + "/v1/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "bob", "bob-pass"))
	cb := callbackParams(t, res)
	st, tok := e.tokenAt(oktaDefault+"/v1/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://spa.test/cb"}, "client_id": {"spa"}, "code_verifier": {verifier}}, "", "")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	_, keys := e.browser().get(oktaDefault + "/v1/keys")
	if !strings.Contains(keys, `"keys"`) || !e.verifiesWithJWKS(tok["id_token"].(string)) {
		t.Errorf("ID token does not verify with the key set at /v1/keys:\n%s", keys)
	}
	if st, _, out := e.call("GET", oktaDefault+"/v1/userinfo", nil, bearer(tok["access_token"].(string))); st != 200 {
		t.Errorf("userinfo: %d %v", st, out)
	}
}

// postStatus posts an empty form to path and returns the status.
func (e *env) postStatus(path string) int {
	e.t.Helper()
	res, err := http.Post(e.ts.URL+path, "application/x-www-form-urlencoded", strings.NewReader(url.Values{"client_id": {"web"}}.Encode()))
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestOktaDevicePath(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Device path only with the device flow
	// (the 404 half held before the routes existed: characterisation)
	if st := newOkta(t, oktaBlock, nil).postStatus(oktaDefault + "/v1/device/authorize"); st != 404 {
		t.Errorf("device path with the device flow off: %d", st)
	}
	e := newOkta(t, oktaBlock+`"device_flow": {"enabled": true},`, nil)
	st, _, out := e.call("POST", oktaDefault+"/v1/device/authorize", url.Values{"scope": {"openid"}}, basic("web", "web-secret"))
	if st != 200 || out["device_code"] == nil {
		t.Errorf("device path with the device flow on: %d %v", st, out)
	}
	if d := e.discovery(oktaDefault + "/.well-known/openid-configuration"); d["device_authorization_endpoint"] != e.ts.URL+oktaDefault+"/v1/device/authorize" {
		t.Errorf("discovery device_authorization_endpoint %v", d["device_authorization_endpoint"])
	}
}

func TestOktaOrgPaths(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Org authorization server paths
	e := newOkta(t, oktaWith(`"authorization_server": "org"`), nil)
	if res, body := e.browser().get("/oauth2/v1/keys"); res.StatusCode != 200 || !strings.Contains(body, `"keys"`) {
		t.Errorf("/oauth2/v1/keys: %d", res.StatusCode)
	}
	if d := e.discovery("/.well-known/openid-configuration"); d["issuer"] != e.ts.URL {
		t.Errorf("root discovery issuer %v", d["issuer"])
	}
	for _, p := range []string{oktaDefault + "/v1/keys", oktaDefault + "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/oauth2"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s under org: %d", p, res.StatusCode)
		}
	}
}

// Characterisation: these were 404 before the routes existed, and the
// literal routes keep them so.
func TestOktaLookAlikePaths(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Look-alike and foreign paths
	e := newOkta(t, oktaBlock, nil)
	for _, p := range []string{"/oauth2/other/v1/keys", oktaDefault + "/v1/keys/extra", "/oauth2/v1/keys", oktaDefault + "/v2/keys",
		"/.well-known/oauth-authorization-server/oauth2/other", oktaDefault + "/v1/bc/authorize"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	if st := e.postStatus(oktaDefault + "/v1/token/extra"); st != 404 {
		t.Errorf("token look-alike: %d", st)
	}
}

func TestOktaPathsWithoutProfile(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / No Okta paths without the profile
	e := newEnvJSON(t, `"emulate": {"profile": "none", "okta": {"authorization_server": "default"}},`, nil)
	for _, p := range []string{oktaDefault + "/.well-known/openid-configuration", oktaDefault + "/v1/keys", "/.well-known/oauth-authorization-server" + oktaDefault} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without the profile: %d", p, res.StatusCode)
		}
	}
}

func TestOktaID(t *testing.T) {
	t.Parallel()
	// Pinned values, computed by an independent Python script (base62 of
	// SHA-256 over "idpify-okta\x00" + prefix + "\x00" + name, digits then
	// upper then lower case, first 17 characters), so a refactor cannot
	// silently change every ID.
	if got := oktaID("00u", "alice"); got != "00uQXDYqtALG7HXqEchU" {
		t.Errorf("oktaID(00u, alice) = %s", got)
	}
	if got := oktaID("00o", "http://idp.test"); got != "00oBNjT0exlq3PEtP6Zl" {
		t.Errorf("oktaID(00o, http://idp.test) = %s", got)
	}
	for _, id := range []string{"alice", "bob", "", "00uabc", "00uixa271s6x7qt8I0h7x", "a1b2c3d4-5678-90ab-cdef-1234567890ab"} {
		got := oktaUserID(id)
		if !oktaUserForm.MatchString(got) || got == id {
			t.Errorf("oktaUserID(%q) = %q", id, got)
		}
	}
	if got := oktaUserID("00uixa271s6x7qt8I0h7"); got != "00uixa271s6x7qt8I0h7" {
		t.Errorf("an ID in Okta form is not kept: %s", got)
	}
	if oktaUserID("alice") == oktaUserID("bob") {
		t.Error("alice and bob have the same Okta user ID")
	}
	if org := oktaID("00o", "http://idp.test"); !regexp.MustCompile(`^00o[A-Za-z0-9]{17}$`).MatchString(org) {
		t.Errorf("org ID %s", org)
	}
}

func TestOktaUserIDs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() + "/data"
	e := newOkta(t, oktaBlock, func(c *config.Config) {
		c.InMemory, c.DataDir = false, dir
		c.Users = append(c.Users,
			config.UserSeed{Username: "okta", Password: "okta-pass", ID: "00uixa271s6x7qt8I0h7"},
			config.UserSeed{Username: "short", Password: "short-pass", ID: "00uabc"},
			config.UserSeed{Username: "long", Password: "long-pass", ID: "00uixa271s6x7qt8I0h7x"})
	})
	sub := func(user string) string {
		s, _ := e.claimsOf(e.oktaFlow(oktaDefault, user, user+"-pass", "openid"), "id_token")["sub"].(string)
		return s
	}

	// Spec: emulation-profiles / Derived user ID
	alice, bob := sub("alice"), sub("bob")
	if !oktaUserForm.MatchString(alice) || !oktaUserForm.MatchString(bob) || alice == bob {
		t.Fatalf("subs alice %q, bob %q", alice, bob)
	}
	e.mustRestart(nil)
	if again := sub("alice"); again != alice {
		t.Errorf("alice's sub after a restart %q, before %q", again, alice)
	}

	// Spec: emulation-profiles / User ID already in Okta form
	if got := sub("okta"); got != "00uixa271s6x7qt8I0h7" {
		t.Errorf("Okta-form user ID: sub %q", got)
	}

	// Spec: emulation-profiles / Look-alike user ID is derived
	for _, u := range []string{"short", "long"} {
		if got := sub(u); got == e.user(u).ID || !oktaUserForm.MatchString(got) {
			t.Errorf("%s (ID %s): sub %q", u, e.user(u).ID, got)
		}
	}
}

// withOktaApps adds svc (confidential, for client credentials) and api-b
// (an API exposing read).
func withOktaApps(c *config.Config) {
	c.Clients = append(c.Clients,
		config.ClientSeed{ClientID: "svc", ClientSecret: "svc-secret", RedirectURIs: []string{"http://svc.test/cb"}},
		config.ClientSeed{ClientID: "api-b", ClientSecret: "api-b-secret", RedirectURIs: []string{"http://api-b.test/cb"}, APIScopes: []string{"read"}})
}

// jsonOf is v as JSON, for comparing arrays.
func jsonOf(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestOktaAccessToken(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, func(c *config.Config) {
		withOktaApps(c)
		c.Users[0].Claims = map[string]any{"scp": "admin", "cid": "x"}
	})
	uid := oktaUserID(e.user("alice").ID)

	// Spec: emulation-profiles / User access token
	at := e.claimsOf(e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile read:messages"), "access_token")
	for k, want := range map[string]string{"iss": e.ts.URL + oktaDefault, "aud": "api://default", "cid": "web", "uid": uid, "sub": "alice", "ver": "1"} {
		if fmt.Sprint(at[k]) != want {
			t.Errorf("access token %s = %v, want %v", k, at[k], want)
		}
	}
	if jti, _ := at["jti"].(string); !strings.HasPrefix(jti, "AT.") {
		t.Errorf("access token jti %v", at["jti"])
	}
	if got := jsonOf(at["scp"]); got != `["openid","profile","read:messages"]` {
		t.Errorf("access token scp %s", got)
	}

	// Spec: emulation-profiles / Custom claim does not override access token claims
	at = e.claimsOf(e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid"), "access_token")
	if jsonOf(at["scp"]) != `["openid"]` || at["cid"] != "web" {
		t.Errorf("custom claims: scp %v, cid %v", at["scp"], at["cid"])
	}

	// Spec: emulation-profiles / IdPify API scope keeps the API audience
	at = e.claimsOf(e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid api://api-b/read"), "access_token")
	if at["aud"] != "api-b" || jsonOf(at["scp"]) != `["read"]` {
		t.Errorf("API scope: aud %v, scp %v", at["aud"], at["scp"])
	}

	// Spec: emulation-profiles / Configured audience
	const as = "/oauth2/aus1a2b3c4d5e6f7g8h9"
	c := newOkta(t, oktaWith(`"authorization_server": "aus1a2b3c4d5e6f7g8h9", "audience": "https://api.example.test"`), withOktaApps)
	st, tok := c.tokenAt(as+"/v1/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"read"}}, "svc", "svc-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, tok)
	}
	at = c.claimsOf(tok, "access_token")
	for k, want := range map[string]any{"iss": c.ts.URL + as, "aud": "https://api.example.test", "sub": "svc", "cid": "svc"} {
		if at[k] != want {
			t.Errorf("app-only token %s = %v, want %v", k, at[k], want)
		}
	}
	if jsonOf(at["scp"]) != `["read"]` || at["uid"] != nil {
		t.Errorf("app-only token scp %v, uid %v", at["scp"], at["uid"])
	}

	// Spec: emulation-profiles / Org authorization server audience
	o := newOkta(t, oktaWith(`"authorization_server": "org"`), nil)
	at = o.claimsOf(o.oktaFlow("/oauth2", "alice", "alice-pass", "openid"), "access_token")
	if at["aud"] != o.ts.URL || at["iss"] != o.ts.URL {
		t.Errorf("org access token: aud %v, iss %v", at["aud"], at["iss"])
	}
}

func TestOktaIDTokenClaims(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, func(c *config.Config) {
		c.Users[0].Claims = map[string]any{"sub": "x", "ver": "9", "idp": "x"}
	})
	org := oktaID("00o", e.ts.URL)

	// Spec: emulation-profiles / ID token claims (Okta)
	// Spec: emulation-profiles / Custom claim does not override (Okta)
	id := e.claimsOf(e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile email"), "id_token")
	for k, want := range map[string]string{"sub": oktaUserID(e.user("alice").ID), "ver": "1", "idp": org, "aud": "web",
		"preferred_username": "alice", "amr": "[pwd]"} {
		if fmt.Sprint(id[k]) != want {
			t.Errorf("ID token %s = %v, want %v", k, id[k], want)
		}
	}
	if jti, _ := id["jti"].(string); !strings.HasPrefix(jti, "ID.") {
		t.Errorf("ID token jti %v", id["jti"])
	}
}

func TestOktaUserinfoSubject(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)

	// Spec: emulation-profiles / Userinfo subject
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile")
	st, _, info := e.call("GET", oktaDefault+"/v1/userinfo", nil, bearer(tok["access_token"].(string)))
	if st != 200 || info["sub"] != oktaUserID(e.user("alice").ID) || info["preferred_username"] != "alice" {
		t.Errorf("userinfo: %d %v", st, info)
	}
}

func TestOktaIntrospect(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)

	// Spec: emulation-profiles / Introspection
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile")
	st, out := e.tokenAt(oktaDefault+"/v1/introspect", url.Values{"token": {tok["access_token"].(string)}}, "web", "web-secret")
	for k, want := range map[string]any{"active": true, "username": "alice", "uid": oktaUserID(e.user("alice").ID), "sub": "alice", "scope": "openid profile"} {
		if out[k] != want {
			t.Errorf("introspection %s = %v, want %v (status %d)", k, out[k], want, st)
		}
	}
}

func TestOktaDeletedUser(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)

	// Spec: emulation-profiles / User deleted after the token was issued
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid")
	if err := e.srv.store.DeleteUser(e.user("alice").ID); err != nil {
		t.Fatal(err)
	}
	if st, h, _ := e.call("GET", oktaDefault+"/v1/userinfo", nil, bearer(tok["access_token"].(string))); st != 401 || !strings.Contains(h.Get("WWW-Authenticate"), "invalid_token") {
		t.Errorf("userinfo for a deleted user: %d %v", st, h.Get("WWW-Authenticate"))
	}
	// A token without uid (an app-only token) names no user either.
	now := time.Now()
	appOnly, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL + oktaDefault, "sub": "bob", "client_id": "web", "cid": "web",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.call("GET", oktaDefault+"/v1/userinfo", nil, bearer(appOnly)); st != 401 {
		t.Errorf("userinfo for a token without uid: %d", st)
	}
}

func TestOktaBackchannelSub(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := newOkta(t, oktaBlock, func(c *config.Config) { c.Clients[0].BackchannelLogoutURI = web.uri() })

	// Spec: emulation-profiles / Back-channel logout names the Okta user
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	if res, _ := b.follow(b.get(oktaDefault + "/v1/authorize?" + q.Encode())); callbackParams(t, res).Get("code") == "" {
		t.Fatal("no code")
	}
	b.signOut("/logout")
	lt := payload(t, web.token(t))
	if lt["sub"] != oktaUserID(e.user("alice").ID) || lt["iss"] != e.ts.URL+oktaDefault {
		t.Errorf("logout token sub %v, iss %v", lt["sub"], lt["iss"])
	}
}

// oktaGroups returns the groups of the ID token, the access token and
// userinfo after alice's code flow with scope.
func (e *env) oktaGroups(scope string) (id, at, info any) {
	e.t.Helper()
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", scope)
	st, _, out := e.call("GET", oktaDefault+"/v1/userinfo", nil, bearer(tok["access_token"].(string)))
	if st != 200 {
		e.t.Fatalf("userinfo: %d %v", st, out)
	}
	return e.claimsOf(tok, "id_token")["groups"], e.claimsOf(tok, "access_token")["groups"], out["groups"]
}

func TestOktaGroups(t *testing.T) {
	t.Parallel()
	groups := func(g ...string) func(*config.Config) { return func(c *config.Config) { c.Users[0].Groups = g } }

	// Spec: emulation-profiles / Filtered groups
	e := newOkta(t, oktaWith(`"groups_filter": "app-.*"`), groups("app-admins", "Everyone", "xapp-users"))
	id, at, info := e.oktaGroups("openid groups")
	for name, g := range map[string]any{"ID token": id, "access token": at, "userinfo": info} {
		if jsonOf(g) != `["app-admins"]` {
			t.Errorf("%s groups %s", name, jsonOf(g))
		}
	}

	// Spec: emulation-profiles / No groups scope
	e = newOkta(t, oktaBlock, groups("admins"))
	id, at, info = e.oktaGroups("openid profile")
	if id != nil || at != nil || info != nil {
		t.Errorf("without the groups scope: ID %v, access %v, userinfo %v", id, at, info)
	}

	// Spec: emulation-profiles / No matching group
	e = newOkta(t, oktaWith(`"groups_filter": "app-.*"`), groups("Everyone"))
	id, at, info = e.oktaGroups("openid groups")
	if id != nil || at != nil || info != nil {
		t.Errorf("no matching group: ID %v, access %v, userinfo %v", id, at, info)
	}
}

// oktaSignedIn signs user in to web through the Okta authorization
// endpoint in a new browser and returns the browser and the ID token.
func (e *env) oktaSignedIn(user, pass string) (*browser, string) {
	e.t.Helper()
	b, _ := e.signIn(user, pass)
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "nonce": {"n"}}
	res, _ := b.follow(b.get(oktaDefault + "/v1/authorize?" + q.Encode()))
	st, tok := e.tokenAt(oktaDefault+"/v1/token", url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(e.t, res).Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token for %s: %d %v", user, st, tok)
	}
	return b, tok["id_token"].(string)
}

func TestOktaLogout(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)
	logout := func(b *browser, q url.Values) (*http.Response, string) {
		return b.get(oktaDefault + "/v1/logout?" + q.Encode())
	}

	// Spec: emulation-profiles / Logout without a hint
	b, aliceID := e.oktaSignedIn("alice", "alice-pass")
	res, body := logout(b, url.Values{"post_logout_redirect_uri": {"http://app.test/"}})
	if res.StatusCode != 400 || !strings.Contains(body, "id_token_hint") || res.Header.Get("Location") != "" {
		t.Errorf("without a hint: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if !b.signedIn() {
		t.Error("signed out by a logout without a hint")
	}

	// Spec: emulation-profiles / Logout with a foreign or tampered hint
	_, bobID := e.oktaSignedIn("bob", "bob-pass")
	claims := payload(t, aliceID)
	claims["iss"] = e.ts.URL
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, claims, "JWT")
	if err != nil {
		t.Fatal(err)
	}
	for name, hint := range map[string]string{"bad signature": jose.Tamper(aliceID), "configured issuer": plain, "bob's ID token": bobID, "not a JWT": "x"} {
		res, body := logout(b, url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"http://app.test/"}})
		if res.StatusCode != 400 || !strings.Contains(body, "id_token_hint") || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %q", name, res.StatusCode, res.Header.Get("Location"))
		}
		if !b.signedIn() {
			t.Fatalf("%s: signed out", name)
		}
	}

	// Spec: emulation-profiles / Logout with a valid hint
	res, _ = logout(b, url.Values{"id_token_hint": {aliceID}, "post_logout_redirect_uri": {"http://app.test/"}, "state": {"s1"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "http://app.test/?state=s1" {
		t.Errorf("valid hint: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if b.signedIn() {
		t.Error("still signed in after a logout with a valid hint")
	}

	// Spec: emulation-profiles / Root logout unchanged
	// (characterisation: the root /logout never needed a hint)
	b, _ = e.oktaSignedIn("alice", "alice-pass")
	b.signOut("/logout")
	if b.signedIn() {
		t.Error("still signed in after /logout without a hint")
	}
}

func TestOktaFaultAdminForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	form := func(fault string) url.Values {
		return url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "post_logout_redirect_uris": {"http://app.test/"}, "mfa": {"optional"}, "fault": {fault}}
	}

	// Spec: emulation-profiles / Okta fault set in the admin form without the profile
	res, body := a.post("/admin/clients/web", form("okta_missing_groups"))
	if res.StatusCode != 400 || !strings.Contains(body, "okta") {
		t.Errorf("save with okta_missing_groups: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("web"); c.Fault != "" {
		t.Errorf("client saved with fault %q", c.Fault)
	}
	// Without the CSRF token the form is refused as always.
	f := form("okta_scp_string")
	f.Del("csrf")
	if res, _ := a.post("/admin/clients/web", f); res.StatusCode != 403 {
		t.Errorf("save without CSRF: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("web"); c.Fault != "" {
		t.Errorf("client saved with fault %q", c.Fault)
	}
	// The client page does not offer Okta faults without the profile, and
	// does under it.
	if _, page := a.get("/admin/clients/web"); strings.Contains(page, "okta_") {
		t.Error("client page without the profile offers an Okta fault")
	}
	o := newOkta(t, oktaBlock, nil)
	oa, ocsrf := o.signIn("admin", "admin-pass")
	if _, page := oa.get("/admin/clients/web"); !strings.Contains(page, `value="okta_scp_string"`) || !strings.Contains(page, `value="okta_missing_groups"`) {
		t.Error("client page under the profile does not offer the Okta faults")
	}
	f = form("okta_missing_groups")
	f.Set("csrf", ocsrf)
	if res, _ := oa.post("/admin/clients/web", f); res.StatusCode != http.StatusSeeOther {
		t.Errorf("save under the profile: %d", res.StatusCode)
	}
	if c, _ := o.srv.store.Client("web"); c.Fault != "okta_missing_groups" {
		t.Errorf("fault under the profile %q", c.Fault)
	}
	// A fault stored before a profile switch may stay when the client is
	// saved again (the client page shows it with a warning).
	e.setClientFault("web", "okta_scp_string")
	if res, _ := a.post("/admin/clients/web", form("okta_scp_string")); res.StatusCode != http.StatusSeeOther {
		t.Errorf("save keeping a stored Okta fault: %d", res.StatusCode)
	}
}

func TestOktaFaults(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, func(c *config.Config) { c.Users[0].Groups = []string{"admins"} })
	verifies := func(tok map[string]any) {
		t.Helper()
		for _, k := range []string{"id_token", "access_token"} {
			if !e.verifiesWithJWKS(tok[k].(string)) {
				t.Errorf("%s does not verify with the published keys", k)
			}
		}
	}

	// Spec: emulation-profiles / scp as a string
	clean := e.claimsOf(e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile"), "access_token")
	e.setClientFault("web", "okta_scp_string")
	tok := e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid profile")
	verifies(tok)
	at := e.claimsOf(tok, "access_token")
	if at["scp"] != "openid profile" {
		t.Errorf("scp %#v", at["scp"])
	}
	for k, v := range clean {
		if k != "scp" && k != "jti" && k != "iat" && k != "nbf" && k != "exp" && k != "auth_time" && k != "sid" && jsonOf(at[k]) != jsonOf(v) {
			t.Errorf("okta_scp_string changed %s: %v, without the fault %v", k, at[k], v)
		}
	}

	// Spec: emulation-profiles / Missing groups
	e.setClientFault("web", "okta_missing_groups")
	id, atg, info := e.oktaGroups("openid groups")
	if id != nil || jsonOf(atg) != `["admins"]` || jsonOf(info) != `["admins"]` {
		t.Errorf("okta_missing_groups: ID %v, access %v, userinfo %v", id, atg, info)
	}

	// Spec: emulation-profiles / Wrong audience under Okta
	e.setClientFault("web", "wrong_audience")
	tok = e.oktaFlow(oktaDefault, "alice", "alice-pass", "openid")
	verifies(tok)
	for _, k := range []string{"id_token", "access_token"} {
		if aud := e.claimsOf(tok, k)["aud"]; aud == "api://default" || aud == "web" || aud == nil {
			t.Errorf("%s aud %v", k, aud)
		}
	}
}

// Characterisation: the profile has no SAML hooks or SAML routes, so this
// held as soon as the profile existed.
func TestOktaSAMLUnchanged(t *testing.T) {
	t.Parallel()
	e, plain := newOkta(t, oktaBlock, nil), newEnv(t)

	// Spec: emulation-profiles / SAML under the Okta profile
	if _, body := e.browser().get("/saml/metadata"); !strings.Contains(body, `entityID="`+e.ts.URL+`"`) {
		t.Error("SAML entity ID is not the configured issuer under the Okta profile")
	}
	got, want := e.samlAttributesFor(), plain.samlAttributesFor()
	// The user IDs are random per server; the uid attribute carries them.
	if got["uid"] != e.user("alice").ID || want["uid"] != plain.user("alice").ID {
		t.Errorf("uid attributes %q, %q", got["uid"], want["uid"])
	}
	delete(got, "uid")
	delete(want, "uid")
	if jsonOf(got) != jsonOf(want) {
		t.Errorf("attributes under the Okta profile %v, without a profile %v", got, want)
	}

	// Spec: emulation-profiles / No Okta SAML paths
	for _, p := range []string{"/app/example/exk1a2b3c4d5e6f7g8h9/sso/saml", "/app/example/exk1a2b3c4d5e6f7g8h9/sso/saml/metadata"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestOktaOverview(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, nil)

	// Spec: emulation-profiles / Okta on the overview
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Okta" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"Okta issuer", "<code>" + e.ts.URL + oktaDefault + "</code>", "Okta discovery",
		"<code>" + e.ts.URL + oktaDefault + "/.well-known/openid-configuration</code>", "Okta access-token audience", "<code>api://default</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Okta profile lacks %s", want)
		}
	}
	// The org authorization server has no audience row.
	o := newOkta(t, oktaWith(`"authorization_server": "org"`), nil)
	if _, body := o.browserSignedIn("admin", "admin-pass").get("/admin"); !strings.Contains(body, "<code>"+o.ts.URL+"/.well-known/openid-configuration</code>") ||
		strings.Contains(body, "Okta access-token audience") {
		t.Error("overview under the org authorization server")
	}

	// Spec: emulation-profiles / Not an administrator (Okta)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Okta") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Okta"))
	}
}

// CIBA runs at the root endpoint, which the Okta discovery lists; an ID
// token hint names the user by the Okta user ID, as the ID token does.
func TestOktaCIBA(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, withCIBA)
	if d := e.discovery(oktaDefault + "/.well-known/openid-configuration"); d["backchannel_authentication_endpoint"] != e.ts.URL+"/bc-authorize" {
		t.Errorf("discovery backchannel_authentication_endpoint %v", d["backchannel_authentication_endpoint"])
	}
	hint := e.idTokenFor("alice", "bank", "sub", oktaUserID(e.user("alice").ID))
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "id_token_hint", hint, "binding_message", "okta")
	if st != 200 {
		t.Fatalf("backchannel authentication with an Okta ID token hint: %d %v", st, out)
	}
	id, _ := out["auth_req_id"].(string)
	e.cibaApproveDirect(id)
	st, tok := e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	at := e.claimsOf(tok, "access_token")
	if at["iss"] != e.ts.URL+oktaDefault || at["uid"] != oktaUserID(e.user("alice").ID) || at["aud"] != "api://default" {
		t.Errorf("CIBA access token: %v", at)
	}
}
