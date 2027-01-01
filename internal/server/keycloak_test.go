package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// Keycloak compatibility (openspec change keycloak-profile).

// keycloakRealm is the realm of the Keycloak tests.
const keycloakRealm = "shop-test"

// keycloakBlock chooses the Keycloak profile with realm shop-test.
const keycloakBlock = `"emulate": {"profile": "keycloak", "keycloak": {"realm": "` + keycloakRealm + `"}},`

// keycloakWith chooses the Keycloak profile with realm shop-test and these
// further settings (members of emulate.keycloak).
func keycloakWith(settings string) string {
	return `"emulate": {"profile": "keycloak", "keycloak": {"realm": "` + keycloakRealm + `", ` + settings + `}},`
}

// kcOIDC is the realm's OpenID Connect path prefix.
const kcOIDC = "/realms/" + keycloakRealm + "/protocol/openid-connect"

// newKeycloak is a server with the Keycloak profile (block), the test API
// and a confidential client svc for the client credentials grant.
func newKeycloak(t *testing.T, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		withAPI(c)
		c.Users[1].MFA, c.Users[1].TOTPSecret = "optional", "" // bob signs in with a password only
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "svc", ClientSecret: "svc-secret", RedirectURIs: []string{"http://svc.test/cb"}})
		if mutate != nil {
			mutate(c)
		}
	})
}

// kcFlow signs user in to web through the realm's auth path in a new
// browser and redeems the code at its token path. It returns the browser,
// the callback's parameters and the token response.
func (e *env) kcFlow(user, pass, scope string) (*browser, url.Values, map[string]any) {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"},
		"scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	_, body := b.follow(b.get(kcOIDC + "/auth?" + q.Encode()))
	res, _ := b.follow(b.password(body, user, pass))
	cb := callbackParams(e.t, res)
	st, tok := e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token at the realm for %s: %d %v", user, st, tok)
	}
	return b, cb, tok
}

// kcCall sends a request with an optional bearer token and returns the
// response and its body.
func (e *env) kcCall(method, path, bearer string, form url.Values) (*http.Response, string) {
	e.t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res, b.String()
}

func TestKeycloakIssuerAndPaths(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, nil)
	iss := e.ts.URL + "/realms/" + keycloakRealm

	// Spec: emulation-profiles / Code flow at the realm paths
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	for _, k := range []string{"id_token", "access_token"} {
		if got := e.claimsOf(tok, k)["iss"]; got != iss {
			t.Errorf("%s iss %v, want %s", k, got, iss)
		}
	}
	_, certs := e.kcCall("GET", kcOIDC+"/certs", "", nil)
	_, root := e.kcCall("GET", "/jwks", "", nil)
	if certs == "" || certs != root {
		t.Errorf("realm certs differ from the key set: %q", certs)
	}

	// Spec: emulation-profiles / Realm discovery
	d := e.discovery("/realms/" + keycloakRealm + "/.well-known/openid-configuration")
	p := iss + "/protocol/openid-connect"
	for k, want := range map[string]string{
		"issuer": iss, "authorization_endpoint": p + "/auth", "token_endpoint": p + "/token", "userinfo_endpoint": p + "/userinfo",
		"jwks_uri": p + "/certs", "end_session_endpoint": p + "/logout", "introspection_endpoint": p + "/token/introspect",
		"revocation_endpoint": p + "/revoke", "pushed_authorization_request_endpoint": p + "/ext/par/request",
	} {
		if d[k] != want {
			t.Errorf("discovery %s = %v, want %s", k, d[k], want)
		}
	}

	// Spec: emulation-profiles / Another realm
	for _, path := range []string{"/realms/master/.well-known/openid-configuration", "/realms/master/protocol/openid-connect/token",
		"/realms/" + keycloakRealm + "/protocol/openid-connect/unknown"} {
		method := "GET"
		if strings.HasSuffix(path, "/token") {
			method = "POST"
		}
		if res, _ := e.kcCall(method, path, "", url.Values{}); res.StatusCode != 404 {
			t.Errorf("%s %s: %d, want 404", method, path, res.StatusCode)
		}
	}

	// Spec: emulation-profiles / Token with the configured issuer refused
	now := time.Now()
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": e.claimsOf(tok, "id_token")["sub"], "aud": "account",
		"azp": "web", "client_id": "web", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	if st, out := e.tokenAt(kcOIDC+"/token/introspect", url.Values{"token": {plain}}, "web", "web-secret"); st != 200 || out["active"] != false {
		t.Errorf("introspection of a token with the configured issuer: %d %v", st, out)
	}
}

func TestKeycloakOptionalPaths(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.DeviceFlow.Enabled, c.CIBA.Enabled = true, true })
	d := e.discovery("/realms/" + keycloakRealm + "/.well-known/openid-configuration")
	p := e.ts.URL + kcOIDC
	if d["device_authorization_endpoint"] != p+"/auth/device" || d["backchannel_authentication_endpoint"] != p+"/ext/ciba/auth" {
		t.Errorf("device %v, CIBA %v", d["device_authorization_endpoint"], d["backchannel_authentication_endpoint"])
	}
	st, out := e.tokenAt(kcOIDC+"/auth/device", url.Values{"client_id": {"web"}, "scope": {"openid"}}, "web", "web-secret")
	if st != 200 || out["device_code"] == nil {
		t.Errorf("device authorization at the realm: %d %v", st, out)
	}
	// Without the device flow the path is not there.
	o := newKeycloak(t, keycloakBlock, nil)
	if res, _ := o.kcCall("POST", kcOIDC+"/auth/device", "", url.Values{}); res.StatusCode != 404 {
		t.Errorf("device path without the device flow: %d", res.StatusCode)
	}
}

func TestKeycloakGrants(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, withAPIs)

	// Spec: emulation-profiles / On-behalf-of refused at the realm
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid api://api-a/read")
	st, out := e.tokenAt(kcOIDC+"/token", obo(tok["access_token"].(string)), "api-a", "api-a-secret")
	wantOAuthError(t, "on-behalf-of at the realm", st, out, 400, "unsupported_grant_type")
	if out["error_description"] != "Unsupported grant_type" || out["access_token"] != nil {
		t.Errorf("on-behalf-of answer %v", out)
	}
	d := e.discovery("/realms/" + keycloakRealm + "/.well-known/openid-configuration")
	if g := mustJSON(d["grant_types_supported"]); strings.Contains(g, jwtBearerGrant) || !strings.Contains(g, tokenExchangeGrant) {
		t.Errorf("realm grant_types_supported %s", g)
	}
	// The grant is refused before client authentication.
	st, out = e.tokenAt(kcOIDC+"/token", obo(tok["access_token"].(string)), "api-a", "wrong")
	wantOAuthError(t, "on-behalf-of with a wrong secret", st, out, 400, "unsupported_grant_type")
	// RFC 8693 is Keycloak's standard token exchange.
	if st, out := e.tokenAt(kcOIDC+"/token", rfc8693(tok["access_token"].(string)), "api-a", "api-a-secret"); st != 200 || out["access_token"] == nil {
		t.Errorf("RFC 8693 at the realm: %d %v", st, out)
	}
}

func TestKeycloakSubject(t *testing.T) {
	t.Parallel()
	// A configured user ID, so the user keeps it across the restart.
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.Users[0].ID = "alice-id" })

	// Spec: emulation-profiles / Derived subject
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid profile")
	sub, _ := e.claimsOf(tok, "id_token")["sub"].(string)
	if !isGUID(sub) || e.claimsOf(tok, "access_token")["sub"] != sub {
		t.Fatalf("ID token sub %q, access token sub %v", sub, e.claimsOf(tok, "access_token")["sub"])
	}
	res, body := e.kcCall("GET", kcOIDC+"/userinfo", tok["access_token"].(string), nil)
	ui := map[string]any{}
	json.Unmarshal([]byte(body), &ui)
	if res.StatusCode != 200 || ui["sub"] != sub || ui["preferred_username"] != "alice" {
		t.Fatalf("userinfo: %d %v", res.StatusCode, ui)
	}
	// The same after a restart, and another in another realm.
	if err := e.restart(nil); err != nil {
		t.Fatal(err)
	}
	_, _, tok2 := e.kcFlow("alice", "alice-pass", "openid profile")
	if e.claimsOf(tok2, "id_token")["sub"] != sub {
		t.Errorf("sub differs after a restart")
	}
	if got := keycloakSubject("http://idp.test/realms/a", "alice"); got == keycloakSubject("http://idp.test/realms/b", "alice") {
		t.Errorf("the same sub %s in two realms", got)
	}
	if got := keycloakSubject("http://idp.test/realms/a", "A1B2C3D4-5678-90AB-CDEF-1234567890AB"); got != "a1b2c3d4-5678-90ab-cdef-1234567890ab" {
		t.Errorf("UUID user ID kept as %s", got)
	}

	// Spec: emulation-profiles / Subject of a deleted user
	if err := e.srv.store.DeleteUser(e.user("alice").ID); err != nil {
		t.Fatal(err)
	}
	res, body = e.kcCall("GET", kcOIDC+"/userinfo", tok["access_token"].(string), nil)
	if res.StatusCode != 401 || strings.Contains(body, "alice") {
		t.Errorf("userinfo for a deleted user: %d %s", res.StatusCode, body)
	}
}

// kcAccess decodes the access token of a token response (verified with the
// server's keys).
func (e *env) kcAccess(tok map[string]any) map[string]any {
	e.t.Helper()
	return e.claimsOf(tok, "access_token")
}

// strs turns a JSON array of strings into a Go slice (nil for anything
// else).
func strs(v any) []string {
	a, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestKeycloakAccessToken(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.Users[0].Groups = []string{"staff"} })

	// Spec: emulation-profiles / Access token shape
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	at, id := e.kcAccess(tok), e.claimsOf(tok, "id_token")
	if at["typ"] != "Bearer" || at["azp"] != "web" || at["sid"] == nil || at["sid"] != id["sid"] ||
		mustJSON(at["allowed-origins"]) != `["http://app.test"]` || at["preferred_username"] != "alice" || at["email"] != "alice@x.test" {
		t.Errorf("access token %v", at)
	}
	if _, ok := at["groups"]; ok {
		t.Errorf("access token has groups: %v", at["groups"])
	}

	// Spec: emulation-profiles / Changed access token refused at userinfo
	res, body := e.kcCall("GET", kcOIDC+"/userinfo", jose.Tamper(tok["access_token"].(string)), nil)
	if res.StatusCode != 401 || strings.Contains(body, "alice") {
		t.Errorf("userinfo with a changed token: %d %s", res.StatusCode, body)
	}

	// Spec: emulation-profiles / Client credentials at the realm
	st, out := e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"client_credentials"}}, "svc", "svc-secret")
	if st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
	if app := e.kcAccess(out); app["azp"] != "svc" || app["preferred_username"] != "service-account-svc" || app["typ"] != "Bearer" {
		t.Errorf("app-only access token %v", app)
	} else if ra, _ := app["resource_access"].(map[string]any); ra["account"] != nil {
		t.Errorf("app-only token has account roles: %v", ra)
	}
}

func TestKeycloakRoles(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakWith(`"client_roles": {"orders": {"staff": ["reader"]}, "web": {"staff": ["user"]}}`),
		func(c *config.Config) { c.Users[0].Groups = []string{"staff"} })

	// Spec: emulation-profiles / Client roles from groups
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	at := e.kcAccess(tok)
	realm, _ := at["realm_access"].(map[string]any)
	roles := strs(realm["roles"])
	for _, want := range []string{"default-roles-" + keycloakRealm, "offline_access", "uma_authorization", "staff"} {
		if !slices.Contains(roles, want) {
			t.Errorf("realm roles %v lack %s", roles, want)
		}
	}
	ra, _ := at["resource_access"].(map[string]any)
	if mustJSON(ra["orders"]) != `{"roles":["reader"]}` || mustJSON(ra["web"]) != `{"roles":["user"]}` ||
		mustJSON(ra["account"]) != `{"roles":["manage-account","manage-account-links","view-profile"]}` {
		t.Errorf("resource_access %v", ra)
	}
	// The requester is not its own audience.
	if mustJSON(at["aud"]) != `["orders","account"]` {
		t.Errorf("aud %v", at["aud"])
	}

	// Spec: emulation-profiles / No client roles for the user
	_, _, btok := e.kcFlow("bob", "bob-pass", "openid")
	bt := e.kcAccess(btok)
	if bra, _ := bt["resource_access"].(map[string]any); len(bra) != 1 || bra["account"] == nil || bt["aud"] != "account" {
		t.Errorf("bob: resource_access %v, aud %v", bt["resource_access"], bt["aud"])
	}

	// Spec: emulation-profiles / Roles not in the ID token or userinfo
	id := e.claimsOf(tok, "id_token")
	_, body := e.kcCall("GET", kcOIDC+"/userinfo", tok["access_token"].(string), nil)
	for what, m := range map[string]string{"ID token": mustJSON(id), "userinfo": body} {
		if strings.Contains(m, "realm_access") || strings.Contains(m, "resource_access") {
			t.Errorf("%s has roles: %s", what, m)
		}
	}
}

func TestKeycloakIDToken(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.Users[1].TOTPSecret = bobSeed })

	// Spec: emulation-profiles / ID token shape
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	id := e.claimsOf(tok, "id_token")
	if id["typ"] != "ID" || id["azp"] != "web" || id["acr"] != "1" || id["preferred_username"] != "alice" || id["name"] != "Alice" {
		t.Errorf("ID token %v", id)
	}

	// Spec: emulation-profiles / Two-factor ID token
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}, "nonce": {"n"}}
	_, page := b.follow(b.get(kcOIDC + "/auth?" + q.Encode()))
	_, page = b.follow(b.password(page, "bob", "bob-pass"))
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, page)}, "code": {code}}))
	cb := callbackParams(t, res)
	st, btok := e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || e.claimsOf(btok, "id_token")["acr"] != "2" {
		t.Errorf("two-factor ID token: %d acr %v", st, e.claimsOf(btok, "id_token")["acr"])
	}
}

func TestKeycloakDefaultScopes(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { withAPIs(c); c.Users[0].Groups = []string{"staff"} })

	// Spec: emulation-profiles / Default scopes granted
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	sc := strings.Fields(tok["scope"].(string))
	for _, want := range []string{"openid", "profile", "email"} {
		if !slices.Contains(sc, want) {
			t.Errorf("scope %v lacks %s", sc, want)
		}
	}
	if id := e.claimsOf(tok, "id_token"); id["name"] != "Alice" || id["email"] != "alice@x.test" {
		t.Errorf("ID token %v", id)
	}
	// The client credentials grant gets them too.
	if _, out := e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"client_credentials"}}, "svc", "svc-secret"); !strings.Contains(fmt.Sprint(out["scope"]), "profile") {
		t.Errorf("client credentials scope %v", out["scope"])
	}

	// Spec: emulation-profiles / MicroProfile JWT scope
	_, _, tok = e.kcFlow("alice", "alice-pass", "openid microprofile-jwt")
	at := e.kcAccess(tok)
	if g := strs(at["groups"]); at["upn"] != "alice" || !slices.Contains(g, "staff") || !slices.Contains(g, "offline_access") {
		t.Errorf("microprofile-jwt: upn %v, groups %v", at["upn"], at["groups"])
	}

	// Spec: emulation-profiles / Unknown API scope still refused
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid api://api-a/nope"}, "state": {"s"}}
	res, _ := b.get(kcOIDC + "/auth?" + q.Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_scope" {
		t.Errorf("unknown API scope: %v", cb)
	}
}

// jwtParts decodes a JWT's header and payload without checking it.
func jwtParts(t *testing.T, tok string) (header, payload map[string]any) {
	t.Helper()
	header, payload = map[string]any{}, map[string]any{}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	for i, m := range []map[string]any{header, payload} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(b, &m) != nil {
			t.Fatalf("part %d of %q: %v", i, tok, err)
		}
	}
	return header, payload
}

func TestKeycloakRefreshTokens(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, nil)

	// Spec: emulation-profiles / Refresh token shape
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	rt, _ := tok["refresh_token"].(string)
	h, p := jwtParts(t, rt)
	exp, _ := p["exp"].(float64)
	iat, _ := p["iat"].(float64)
	rexp, _ := tok["refresh_expires_in"].(float64)
	sid := e.claimsOf(tok, "id_token")["sid"]
	if h["alg"] != "HS512" || p["typ"] != "Refresh" || p["azp"] != "web" || p["iss"] != e.ts.URL+"/realms/"+keycloakRealm ||
		p["aud"] != p["iss"] || p["sid"] != sid || p["jti"] == nil || rexp <= 0 || exp-iat != rexp {
		t.Errorf("refresh token header %v, payload %v, refresh_expires_in %v", h, p, tok["refresh_expires_in"])
	}
	if tok["session_state"] != sid || tok["not-before-policy"] != float64(0) {
		t.Errorf("token response session_state %v (sid %v), not-before-policy %v", tok["session_state"], sid, tok["not-before-policy"])
	}
	// offline_access makes it an offline token.
	_, _, off := e.kcFlow("alice", "alice-pass", "openid offline_access")
	if _, op := jwtParts(t, off["refresh_token"].(string)); op["typ"] != "Offline" {
		t.Errorf("offline refresh token typ %v", op["typ"])
	}

	// Spec: emulation-profiles / Old refresh token still usable
	refresh := func(rt string) (int, map[string]any) {
		return e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	}
	st, out := refresh(rt)
	rt2, _ := out["refresh_token"].(string)
	if st != 200 || out["access_token"] == nil || rt2 == "" || rt2 == rt {
		t.Fatalf("first refresh: %d %v", st, out)
	}
	if st, out := refresh(rt); st != 200 || out["access_token"] == nil {
		t.Errorf("refresh with the old token: %d %v", st, out)
	}
	if st, _ := refresh(rt2); st != 200 {
		t.Errorf("refresh with the new token: %d", st)
	}

	// Spec: emulation-profiles / Changed refresh token refused
	parts := strings.Split(rt, ".")
	b := []byte(parts[1])
	if b[5] == 'A' {
		b[5] = 'B'
	} else {
		b[5] = 'A'
	}
	st, out = refresh(parts[0] + "." + string(b) + "." + parts[2])
	wantOAuthError(t, "changed refresh token", st, out, 400, "invalid_grant")
	if out["error_description"] != "Invalid refresh token" {
		t.Errorf("changed refresh token description %v", out["error_description"])
	}
}

func TestKeycloakAuthorizationResponse(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, consentFor("web"))

	// Spec: emulation-profiles / Session state in the response
	o := newKeycloak(t, keycloakBlock, nil)
	_, cb, tok := o.kcFlow("alice", "alice-pass", "openid")
	if cb.Get("iss") != o.ts.URL+"/realms/"+keycloakRealm || cb.Get("session_state") == "" || cb.Get("session_state") != o.claimsOf(tok, "id_token")["sid"] {
		t.Errorf("callback %v, sid %v", cb, o.claimsOf(tok, "id_token")["sid"])
	}

	// Spec: emulation-profiles / Denied request without session state
	b, _ := e.signIn("alice", "alice-pass")
	_, form := b.consentPage(webScopes("openid"))
	res, _ := b.answer(form, "decline")
	if cb := callbackParams(t, res); cb.Get("error") != "access_denied" || cb.Has("session_state") {
		t.Errorf("declined callback %v", cb)
	}
}

// kcCode signs alice in to web at the realm and returns a fresh code.
func (e *env) kcCode() string {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "state": {"s"}}
	_, body := b.follow(b.get(kcOIDC + "/auth?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	return callbackParams(e.t, res).Get("code")
}

func TestKeycloakTokenErrors(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.TestMode.PasswordGrant = true })
	codeForm := func(code string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}
	}
	want := func(what string, st int, out map[string]any, status int, code, desc string) {
		t.Helper()
		if st != status || out["error"] != code || out["error_description"] != desc {
			t.Errorf("%s: %d %v, want %d %s %q", what, st, out, status, code, desc)
		}
	}

	// Spec: emulation-profiles / Wrong client secret at the realm
	code := e.kcCode()
	st, out := e.tokenAt(kcOIDC+"/token", codeForm(code), "web", "wrong")
	want("wrong secret", st, out, 401, "unauthorized_client", "Invalid client or Invalid client credentials")
	st, out = e.tokenAt(kcOIDC+"/token", codeForm(code), "nobody", "x")
	want("unknown client", st, out, 401, "invalid_client", "Invalid client or Invalid client credentials")
	if st, out := e.tokenAt(kcOIDC+"/token", codeForm(code), "web", "web-secret"); st != 200 {
		t.Fatalf("the code after a wrong secret: %d %v", st, out)
	}

	// Spec: emulation-profiles / Code used twice at the realm
	st, out = e.tokenAt(kcOIDC+"/token", codeForm(code), "web", "web-secret")
	want("code used twice", st, out, 400, "invalid_grant", "Code not valid")
	f := codeForm(e.kcCode())
	f.Set("redirect_uri", "http://app.test/other")
	st, out = e.tokenAt(kcOIDC+"/token", f, "web", "web-secret")
	want("wrong redirect URI", st, out, 400, "invalid_grant", "Incorrect redirect_uri")

	// Spec: emulation-profiles / Wrong password at the realm
	pw := url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"wrong"}, "scope": {"openid"}}
	st, out = e.tokenAt(kcOIDC+"/token", pw, "web", "web-secret")
	want("wrong password", st, out, 400, "invalid_grant", "Invalid user credentials")

	// Spec: emulation-profiles / Root token path keeps IdPify's errors
	st, out = e.tokenAt("/token", codeForm(e.kcCode()), "web", "wrong")
	if st != 401 || out["error"] != "invalid_client" || out["error_description"] == "Invalid client or Invalid client credentials" {
		t.Errorf("wrong secret at /token: %d %v", st, out)
	}
	if st, out := e.tokenAt("/token", pw, "web", "web-secret"); out["error_description"] == "Invalid user credentials" {
		t.Errorf("wrong password at /token: %d %v", st, out)
	}
}

func TestKeycloakPKCEError(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / PKCE refused at the realm
	e := newKeycloak(t, keycloakBlock, nil)
	verifier, challenge := pkce()
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"s"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	_, body := b.follow(b.get(kcOIDC + "/auth?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	f := url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")}, "redirect_uri": {"http://app.test/cb"},
		"code_verifier": {verifier + "x"}}
	st, out := e.tokenAt(kcOIDC+"/token", f, "web", "web-secret")
	if st != 400 || out["error"] != "invalid_grant" || out["error_description"] != "PKCE verification failed: Code mismatch" {
		t.Errorf("wrong code verifier: %d %v", st, out)
	}
	// Without a verifier.
	res, _ = b.follow(b.get(kcOIDC + "/auth?" + q.Encode()))
	f.Set("code", callbackParams(t, res).Get("code"))
	f.Del("code_verifier")
	st, out = e.tokenAt(kcOIDC+"/token", f, "web", "web-secret")
	if st != 400 || out["error_description"] != "PKCE code verifier not specified" {
		t.Errorf("no code verifier: %d %v", st, out)
	}
}

func TestKeycloakUserinfoAndIntrospection(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, nil)
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	at := tok["access_token"].(string)

	// Spec: emulation-profiles / Userinfo without openid
	_, cc := e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"client_credentials"}}, "svc", "svc-secret")
	res, body := e.kcCall("GET", kcOIDC+"/userinfo", cc["access_token"].(string), nil)
	if res.StatusCode != 403 || body != "" ||
		res.Header.Get("WWW-Authenticate") != `Bearer realm="`+keycloakRealm+`", error="insufficient_scope", error_description="Missing openid scope"` {
		t.Errorf("token without openid: %d %q %q", res.StatusCode, res.Header.Get("WWW-Authenticate"), body)
	}

	// Spec: emulation-profiles / Introspection at the realm
	st, out := e.tokenAt(kcOIDC+"/token/introspect", url.Values{"token": {at}}, "web", "web-secret")
	if st != 200 || out["active"] != true || out["username"] != "alice" || out["client_id"] != "web" || out["token_type"] != "Bearer" {
		t.Errorf("introspection: %d %v", st, out)
	}

	// Spec: emulation-profiles / Expired token at the realm's userinfo
	e.advance("2h")
	res, body = e.kcCall("GET", kcOIDC+"/userinfo", at, nil)
	if res.StatusCode != 401 || body != "" ||
		res.Header.Get("WWW-Authenticate") != `Bearer realm="`+keycloakRealm+`", error="invalid_token", error_description="Token verification failed"` {
		t.Errorf("expired token: %d %q %q", res.StatusCode, res.Header.Get("WWW-Authenticate"), body)
	}
	res, body = e.kcCall("GET", kcOIDC+"/userinfo", "", nil)
	if res.StatusCode != 401 || body != "" || res.Header.Get("WWW-Authenticate") != `Bearer realm="`+keycloakRealm+`"` {
		t.Errorf("no token: %d %q %q", res.StatusCode, res.Header.Get("WWW-Authenticate"), body)
	}
	// The root userinfo keeps IdPify's answer.
	if res, body := e.kcCall("GET", "/userinfo", at, nil); res.StatusCode != 401 || !strings.Contains(body, "invalid_token") {
		t.Errorf("expired token at /userinfo: %d %s", res.StatusCode, body)
	}
}

// kcLogoutEnv is a Keycloak server where web may send the browser back to
// https://app.test/bye after sign-out.
func kcLogoutEnv(t *testing.T) *env {
	return newKeycloak(t, keycloakBlock, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].PostLogoutRedirectURIs = append(c.Clients[i].PostLogoutRedirectURIs, "https://app.test/bye")
			}
		}
	})
}

var reLogoutCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func TestKeycloakLogoutHints(t *testing.T) {
	t.Parallel()
	e := kcLogoutEnv(t)
	bye := url.QueryEscape("https://app.test/bye")

	// Spec: emulation-profiles / Redirect without hint or client
	b, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	idt := tok["id_token"].(string)
	res, body := b.get(kcOIDC + "/logout?post_logout_redirect_uri=" + bye)
	if res.StatusCode != 400 || !strings.Contains(body, "id_token_hint") || !b.signedIn() {
		t.Errorf("redirect without hint or client: %d, signed in %v", res.StatusCode, b.signedIn())
	}

	// Spec: emulation-profiles / Client differs from the hint
	res, body = b.get(kcOIDC + "/logout?id_token_hint=" + idt + "&client_id=svc")
	if res.StatusCode != 400 || !strings.Contains(body, "id_token_hint") || !b.signedIn() {
		t.Errorf("client differs from the hint: %d, signed in %v", res.StatusCode, b.signedIn())
	}
	// A hint that is no ID token of this realm, and an unregistered URI.
	for what, q := range map[string]string{
		"bad hint":         "id_token_hint=" + jose.Tamper(idt) + "&post_logout_redirect_uri=" + bye,
		"unregistered URI": "id_token_hint=" + idt + "&post_logout_redirect_uri=" + url.QueryEscape("https://evil.test/"),
	} {
		if res, _ := b.get(kcOIDC + "/logout?" + q); res.StatusCode != 400 || !b.signedIn() {
			t.Errorf("%s: %d, signed in %v", what, res.StatusCode, b.signedIn())
		}
	}

	// Spec: emulation-profiles / Logout with a hint
	res, _ = b.get(kcOIDC + "/logout?id_token_hint=" + idt + "&post_logout_redirect_uri=" + bye + "&state=s1")
	if res.StatusCode != 302 && res.StatusCode != 303 || res.Header.Get("Location") != "https://app.test/bye?state=s1" || b.signedIn() {
		t.Errorf("logout with a hint: %d %q, signed in %v", res.StatusCode, res.Header.Get("Location"), b.signedIn())
	}
}

func TestKeycloakLogoutConfirmation(t *testing.T) {
	t.Parallel()
	e := kcLogoutEnv(t)

	// Spec: emulation-profiles / Confirmation with only a client ID
	b, _, _ := e.kcFlow("alice", "alice-pass", "openid")
	path := kcOIDC + "/logout?client_id=web&post_logout_redirect_uri=" + url.QueryEscape("https://app.test/bye") + "&state=s2"
	res, body := b.get(path)
	if res.StatusCode != 200 || !strings.Contains(body, `action="`+kcOIDC+`/logout"`) || !b.signedIn() {
		t.Fatalf("confirmation page: %d, signed in %v\n%s", res.StatusCode, b.signedIn(), body)
	}
	form := url.Values{"confirm": {"1"}, "client_id": {"web"}, "post_logout_redirect_uri": {"https://app.test/bye"}, "state": {"s2"}}

	// Spec: emulation-profiles / Confirmation without a CSRF token
	if res, _ := b.post(kcOIDC+"/logout", form); res.StatusCode != 400 || !b.signedIn() {
		t.Errorf("confirmation without CSRF: %d, signed in %v", res.StatusCode, b.signedIn())
	}
	form.Set("csrf", "wrong")
	if res, _ := b.post(kcOIDC+"/logout", form); res.StatusCode != 400 || !b.signedIn() {
		t.Errorf("confirmation with a wrong CSRF token: %d, signed in %v", res.StatusCode, b.signedIn())
	}

	form.Set("csrf", match(t, reLogoutCSRF, body))
	res, _ = b.post(kcOIDC+"/logout", form)
	if res.StatusCode != 302 && res.StatusCode != 303 || res.Header.Get("Location") != "https://app.test/bye?state=s2" || b.signedIn() {
		t.Errorf("confirmed: %d %q, signed in %v", res.StatusCode, res.Header.Get("Location"), b.signedIn())
	}

	// Without a session the page is not shown: there is nothing to end.
	res, _ = e.browser().get(path)
	if loc := res.Header.Get("Location"); res.StatusCode != 302 && res.StatusCode != 303 || loc != "https://app.test/bye?state=s2" {
		t.Errorf("no session: %d %q", res.StatusCode, loc)
	}
}

func TestKeycloakBackchannelLogout(t *testing.T) {
	t.Parallel()
	e := kcLogoutEnv(t)
	b, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	rt := tok["refresh_token"].(string)

	// Spec: emulation-profiles / Refresh token of another client
	st, out := e.tokenAt(kcOIDC+"/logout", url.Values{"refresh_token": {rt}}, "svc", "svc-secret")
	wantOAuthError(t, "another client's refresh token", st, out, 400, "invalid_grant")
	if st, out := e.tokenAt(kcOIDC+"/logout", url.Values{"refresh_token": {rt}}, "web", "wrong"); st != 401 || out["error"] != "unauthorized_client" {
		t.Errorf("wrong secret: %d %v", st, out)
	}
	if st, _ := e.tokenAt(kcOIDC+"/logout", url.Values{"refresh_token": {"nope"}}, "web", "web-secret"); st != 400 {
		t.Errorf("unknown refresh token: %d", st)
	}
	if !b.signedIn() {
		t.Fatal("a refused back-channel logout ended the session")
	}

	// Spec: emulation-profiles / Server-side logout
	if st, out := e.tokenAt(kcOIDC+"/logout", url.Values{"refresh_token": {rt}}, "web", "web-secret"); st != 204 || b.signedIn() {
		t.Errorf("server-side logout: %d %v, signed in %v", st, out, b.signedIn())
	}
	st, out = e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	wantOAuthError(t, "refresh after logout", st, out, 400, "invalid_grant")
}

const kcSAML = "/realms/" + keycloakRealm + "/protocol/saml"

var (
	reSAMLIssuer = regexp.MustCompile(`<saml:Issuer[^>]*>([^<]*)</saml:Issuer>`)
	reRoleAttr   = regexp.MustCompile(`(?s)<saml:Attribute Name="Role"[^>]*>(.*?)</saml:Attribute>`)
	reAttrValue  = regexp.MustCompile(`<saml:AttributeValue[^>]*>([^<]*)</saml:AttributeValue>`)
)

// kcSAMLSignIn sends an unsigned AuthnRequest from the seeded SP to path,
// signs alice in and returns the decoded Response.
func (e *env) kcSAMLSignIn(path string) (*browser, string) {
	e.t.Helper()
	b := e.browser()
	q := url.Values{"SAMLRequest": {deflateB64(authnRequest("_kc1", "", ""))}, "RelayState": {"r1"}}
	_, body := b.follow(b.get(path + "?" + q.Encode()))
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	_, f := samlPost(e.t, body)
	if f["SAMLResponse"] == "" {
		e.t.Fatalf("no SAMLResponse from %s:\n%s", path, body)
	}
	return b, b64x(e.t, f["SAMLResponse"])
}

func TestKeycloakSAML(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.Users[0].Groups = []string{"staff"} })
	realm := e.ts.URL + "/realms/" + keycloakRealm
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SignResponse = true })

	// Spec: emulation-profiles / Assertion issued by the realm
	b, resp := e.kcSAMLSignIn(kcSAML)
	issuers := reSAMLIssuer.FindAllStringSubmatch(resp, -1)
	if len(issuers) != 2 || issuers[0][1] != realm || issuers[1][1] != realm {
		t.Errorf("issuers %v, want %s twice", issuers, realm)
	}
	if err := saml.VerifyXMLSignature([]byte(resp), e.idpCert()); err != nil {
		t.Errorf("signature: %v", err)
	}

	// Spec: emulation-profiles / Roles in the assertion
	m := reRoleAttr.FindStringSubmatch(resp)
	if m == nil {
		t.Fatalf("no Role attribute in\n%s", resp)
	}
	var roles []string
	for _, v := range reAttrValue.FindAllStringSubmatch(m[1], -1) {
		roles = append(roles, v[1])
	}
	if want := []string{"default-roles-" + keycloakRealm, "offline_access", "uma_authorization", "staff"}; !slices.Equal(roles, want) {
		t.Errorf("Role values %v, want %v", roles, want)
	}

	// Spec: emulation-profiles / Realm descriptor
	res, body := e.kcCall("GET", kcSAML+"/descriptor", "", nil)
	if res.StatusCode != 200 || !strings.Contains(body, `entityID="`+realm+`"`) ||
		!strings.Contains(body, `SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="`+realm+`/protocol/saml"`) ||
		!strings.Contains(body, `SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="`+realm+`/protocol/saml"`) {
		t.Errorf("descriptor: %d\n%s", res.StatusCode, body)
	}
	// IdPify's own metadata names the realm too, at IdPify's paths.
	if _, body := e.kcCall("GET", "/saml/metadata", "", nil); !strings.Contains(body, `entityID="`+realm+`"`) || !strings.Contains(body, e.ts.URL+`/saml/sso"`) {
		t.Errorf("/saml/metadata:\n%s", body)
	}

	// A LogoutRequest at the realm path ends the session (HTTP-Redirect).
	idx := regexp.MustCompile(`SessionIndex="([^"]+)"`).FindStringSubmatch(resp)[1]
	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + idx + `</samlp:SessionIndex></samlp:LogoutRequest>`
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL, sp.SLOBinding = "http://sp.test/slo", "redirect" })
	res, _ = b.get(kcSAML + "?" + url.Values{"SAMLRequest": {deflateB64(lr)}}.Encode())
	loc, _ := url.Parse(res.Header.Get("Location"))
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	if lresp, err := saml.ParseLogoutResponse(data); err != nil || lresp.Issuer != realm || lresp.InResponseTo != "_lr" || b.holdsSession() {
		t.Errorf("logout at the realm: %d %s %+v %v, session %v", res.StatusCode, loc, lresp, err, b.holdsSession())
	}

	// A SOAP LogoutRequest at the realm path.
	key, der := e.soapKey()
	_, idx = e.samlSignIn(spEntity)
	env, id := spSOAPRequest(t, spEntity, "alice@x.test", idx, key, der)
	a := e.postSOAPTo(kcSAML, nil, env)
	wantSOAPSuccess(t, "SOAP logout at the realm", a, id, false)
	if a.resp.Issuer != realm {
		t.Errorf("SOAP answer issuer %q", a.resp.Issuer)
	}
}

func TestKeycloakSAMLSignedRequests(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, nil)
	_, certPEM := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = certPEM, true })

	// Spec: emulation-profiles / Unsigned request when signatures are required
	q := url.Values{"SAMLRequest": {deflateB64(authnRequest("_u", "", ""))}}.Encode()
	res, body := e.browser().get(kcSAML + "?" + q)
	root, rootBody := e.browser().get("/saml/sso?" + q)
	if res.StatusCode != root.StatusCode || res.StatusCode < 400 || !strings.Contains(body, "sign") || !strings.Contains(rootBody, "sign") {
		t.Errorf("unsigned request: realm %d, root %d\n%s", res.StatusCode, root.StatusCode, body)
	}
}

func TestSAMLWithoutKeycloak(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { c.Users[0].Groups = []string{"staff"} })

	// Spec: emulation-profiles / SAML unchanged without the profile
	_, resp := e.kcSAMLSignIn("/saml/sso")
	if is := reSAMLIssuer.FindStringSubmatch(resp); is == nil || is[1] != e.ts.URL {
		t.Errorf("issuer %v", is)
	}
	if res, _ := e.browser().get("/realms/master/protocol/saml"); res.StatusCode != 404 {
		t.Errorf("realm SAML path without the profile: %d", res.StatusCode)
	}

	// Spec: emulation-profiles / No role attribute without the profile
	if reRoleAttr.MatchString(resp) {
		t.Error("Role attribute without the profile")
	}
}

// kcFault is a Keycloak server whose web client has fault.
func kcFault(t *testing.T, fault string) *env {
	return newKeycloak(t, keycloakBlock, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Fault = fault
			}
		}
	})
}

func TestKeycloakFaults(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Access token without audience
	e := kcFault(t, faultKeycloakNoAudience)
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	if at := e.kcAccess(tok); at["aud"] != nil || at["realm_access"] == nil {
		t.Errorf("access token under keycloak_no_audience: %v", at)
	}
	if id := e.claimsOf(tok, "id_token"); id["aud"] != "web" {
		t.Errorf("ID token aud %v", id["aud"])
	}

	// Spec: emulation-profiles / Access token without roles
	e = kcFault(t, faultKeycloakMissingRoles)
	_, _, tok = e.kcFlow("alice", "alice-pass", "openid")
	if at := e.kcAccess(tok); at["realm_access"] != nil || at["resource_access"] != nil || at["aud"] == nil {
		t.Errorf("access token under keycloak_missing_roles: %v", at)
	}
	if st, out := e.tokenAt(kcOIDC+"/token/introspect", url.Values{"token": {tok["access_token"].(string)}}, "web", "web-secret"); st != 200 || out["active"] != true {
		t.Errorf("introspection under keycloak_missing_roles: %d %v", st, out)
	}
}

func TestKeycloakOverview(t *testing.T) {
	t.Parallel()
	e := newKeycloak(t, keycloakBlock, nil)
	realm := e.ts.URL + "/realms/" + keycloakRealm

	// Spec: emulation-profiles / Keycloak on the overview
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Keycloak" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"Keycloak realm issuer", "<code>" + realm + "</code>", "Keycloak realm discovery",
		"<code>" + realm + "/.well-known/openid-configuration</code>", "Keycloak SAML descriptor", "<code>" + realm + "/protocol/saml/descriptor</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Keycloak profile lacks %s", want)
		}
	}

	// Spec: emulation-profiles / Keycloak overview for a non-administrator
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Keycloak") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Keycloak"))
	}
}

// TestKeycloakCrossCheckArtifacts writes, to $JWT_ALG_OUT/keycloak for
// tools/crosscheck, a SAML Response issued by the realm, the realm's
// JWKS, an access and ID token and a refresh token with its HS512 key.
func TestKeycloakCrossCheckArtifacts(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("JWT_ALG_OUT")
	if dir == "" {
		t.Skip("JWT_ALG_OUT not set")
	}
	dir = filepath.Join(dir, "keycloak")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	e := newKeycloak(t, keycloakBlock, func(c *config.Config) { c.Users[0].Groups = []string{"staff"} })
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SignResponse = true })
	_, resp := e.kcSAMLSignIn(kcSAML)
	_, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	_, jwks := e.kcCall("GET", kcOIDC+"/certs", "", nil)
	meta := map[string]any{
		"realm": e.ts.URL + "/realms/" + keycloakRealm, "refresh_key": base64.RawURLEncoding.EncodeToString(e.srv.refreshKey),
		"access_token": tok["access_token"], "id_token": tok["id_token"], "refresh_token": tok["refresh_token"],
	}
	b, _ := json.Marshal(meta)
	for name, data := range map[string][]byte{"response.xml": []byte(resp), "jwks.json": []byte(jwks), "tokens.json": b} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKeycloakRefreshEndsWithSession(t *testing.T) {
	t.Parallel()
	e := kcLogoutEnv(t)
	refresh := func(rt string) (int, map[string]any) {
		return e.tokenAt(kcOIDC+"/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	}

	// Spec: emulation-profiles / Browser sign-out ends refresh tokens
	b, _, tok := e.kcFlow("alice", "alice-pass", "openid")
	rt := tok["refresh_token"].(string)
	if st, _ := refresh(rt); st != 200 {
		t.Fatalf("refresh before sign-out: %d", st)
	}
	b.get(kcOIDC + "/logout?id_token_hint=" + tok["id_token"].(string))
	st, out := refresh(rt)
	wantOAuthError(t, "refresh after a browser sign-out", st, out, 400, "invalid_grant")

	// Spec: emulation-profiles / Offline token survives sign-out
	ob, _, otok := e.kcFlow("alice", "alice-pass", "openid offline_access")
	off := otok["refresh_token"].(string)
	ob.get(kcOIDC + "/logout?id_token_hint=" + otok["id_token"].(string))
	if ob.signedIn() {
		t.Fatal("still signed in")
	}
	if st, out := refresh(off); st != 200 {
		t.Errorf("offline token after a browser sign-out: %d %v", st, out)
	}
	// Spec: emulation-profiles / Server-side sign-out with an offline token
	bb, _, both := e.kcFlow("alice", "alice-pass", "openid offline_access")
	off2 := both["refresh_token"].(string)
	if st, _ := e.tokenAt(kcOIDC+"/logout", url.Values{"refresh_token": {off2}}, "web", "web-secret"); st != 204 {
		t.Fatalf("server-side sign-out: %d", st)
	}
	st, out = refresh(off2)
	wantOAuthError(t, "offline token after its server-side sign-out", st, out, 400, "invalid_grant")
	if st, out := refresh(off); st != 200 {
		t.Errorf("another session's offline token: %d %v", st, out)
	}
	if !bb.signedIn() {
		t.Error("the server-side sign-out of an offline token ended the browser session")
	}
}
