package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// CIBA user codes and signed authentication requests (openspec change
// ciba-extras).

// Spec: decoupled-flows / User code and signing registered
func TestCIBAUserCodeAndSigningRegistered(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withRegistration(c) })
	k := ecKey("e1")
	keys, _ := json.Marshal(json.RawMessage(jwksOf(k)))
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://bank.test/cb"],"grant_types":["`+cibaGrantType+`"],`+
		`"backchannel_user_code_parameter":true,"backchannel_authentication_request_signing_alg":"ES256","jwks":`+string(keys)+`}`)
	if st != http.StatusCreated || out["backchannel_user_code_parameter"] != true || out["backchannel_authentication_request_signing_alg"] != "ES256" {
		t.Fatalf("register: %d %v", st, out)
	}
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 || read["backchannel_user_code_parameter"] != true || read["backchannel_authentication_request_signing_alg"] != "ES256" {
		t.Fatalf("read: %d %v", st, read)
	}
	if c, _ := e.srv.store.Client(out["client_id"].(string)); !c.BackchannelUserCodeParameter || c.BackchannelAuthRequestSigningAlg != "ES256" {
		t.Errorf("stored %+v", c)
	}
}

// withUserCodes gives alice the CIBA user code 4711 and bank
// backchannel_user_code_parameter.
func withUserCodes(c *config.Config) {
	withCIBAClient(func(cs *config.ClientSeed) { cs.BackchannelUserCodeParameter = true })(c)
	for i := range c.Users {
		if c.Users[i].Username == "alice" {
			c.Users[i].CIBAUserCode = "4711"
		}
	}
}

// Spec: decoupled-flows / User code in the configuration and the admin form
func TestCIBAUserCodeAdmin(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withUserCodes)
	a, csrf := e.signIn("admin", "admin-pass")
	alice, bob := e.user("alice"), e.user("bob")
	_, ap := a.get("/admin/users/" + alice.ID)
	_, bp := a.get("/admin/users/" + bob.ID)
	if !strings.Contains(ap, `name="ciba_user_code_remove"`) || strings.Contains(bp, `name="ciba_user_code_remove"`) ||
		!strings.Contains(bp, `name="ciba_user_code"`) || strings.Contains(ap+bp, "4711") {
		t.Fatalf("pages do not show who has a code, or show it")
	}
	form := func(u *store.User, kv ...string) url.Values {
		v := url.Values{"csrf": {csrf}, "username": {u.Username}, "email": {u.Email}, "name": {u.Name}}
		return with(v, kv...)
	}
	if res, _ := a.post("/admin/users/"+bob.ID, form(bob, "ciba_user_code", "2468")); res.StatusCode != 303 {
		t.Fatalf("set bob's code: %d", res.StatusCode)
	}
	if res, _ := a.post("/admin/users/"+alice.ID, form(alice, "ciba_user_code_remove", "on")); res.StatusCode != 303 {
		t.Fatalf("remove alice's code: %d", res.StatusCode)
	}
	if b := e.user("bob"); !store.CheckPassword(b.CIBAUserCodeHash, "2468") {
		t.Error("bob's code was not set")
	}
	if a := e.user("alice"); a.CIBAUserCodeHash != "" {
		t.Error("alice's code was not removed")
	}
	// A blank field keeps the code.
	if res, _ := a.post("/admin/users/"+bob.ID, form(bob)); res.StatusCode != 303 || !store.CheckPassword(e.user("bob").CIBAUserCodeHash, "2468") {
		t.Errorf("blank field: %d", res.StatusCode)
	}
}

// Spec: decoupled-flows / Too short a user code
// (the admin form; the configuration's half is in internal/config)
func TestCIBAUserCodeTooShort(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	a, csrf := e.signIn("admin", "admin-pass")
	bob := e.user("bob")
	res, body := a.post("/admin/users/"+bob.ID, url.Values{"csrf": {csrf}, "username": {"bob"}, "email": {bob.Email}, "ciba_user_code": {"123"}})
	if res.StatusCode != 400 || !strings.Contains(body, "CIBA user code") || e.user("bob").CIBAUserCodeHash != "" {
		t.Fatalf("short code: %d", res.StatusCode)
	}
}

// The test API sets and removes user codes.
func TestCIBAUserCodeTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withAPI(c) })
	if st, body := e.testAPICall("PATCH", "/test/users/bob", apiKey, `{"ciba_user_code": "2468"}`); st != 200 || !store.CheckPassword(e.user("bob").CIBAUserCodeHash, "2468") {
		t.Fatalf("set: %d %s", st, body)
	}
	if st, body := e.testAPICall("PATCH", "/test/users/bob", apiKey, `{"ciba_user_code": "12"}`); st != 400 {
		t.Fatalf("short: %d %s", st, body)
	}
	if st, body := e.testAPICall("PATCH", "/test/users/bob", apiKey, `{"ciba_user_code": ""}`); st != 200 || e.user("bob").CIBAUserCodeHash != "" {
		t.Fatalf("remove: %d %s", st, body)
	}
}

// Spec: decoupled-flows / User code checked
func TestCIBAUserCodeChecked(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withUserCodes)
	req := func(user string, kv ...string) (int, map[string]any) {
		return e.bcAuthorize("bank", "bank-secret", append([]string{"scope", "openid", "login_hint", user}, kv...)...)
	}
	st, out := req("alice")
	wantOAuthError(t, "no code", st, out, 400, "missing_user_code")
	st, out = req("alice", "user_code", "1234")
	wantOAuthError(t, "wrong code", st, out, 400, "invalid_user_code")
	if st, out = req("alice", "user_code", "4711"); st != 200 {
		t.Fatalf("right code: %d %v", st, out)
	}
	st, out = req("bob", "user_code", "4711")
	wantOAuthError(t, "user without a code", st, out, 400, "invalid_user_code")
	if n := len(e.cibaRequestsOf("alice")); n != 1 {
		t.Errorf("alice has %d requests", n)
	}
	if n := len(e.cibaRequestsOf("bob")); n != 0 {
		t.Errorf("bob has %d requests", n)
	}
}

// cibaJWT is a signed authentication request of bank with claims over the
// required ones.
func (e *env) cibaJWT(k *clientKey, alg string, kv ...any) string {
	now := time.Now()
	c := map[string]any{"iss": "bank", "aud": e.ts.URL, "exp": now.Add(time.Minute).Unix(), "iat": now.Unix(), "nbf": now.Unix(),
		"jti": store.RandomToken(8), "scope": "openid", "login_hint": "alice"}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return k.signJWT(alg, nil, c)
}

// Spec: decoupled-flows / Signed request accepted
func TestCIBASignedRequest(t *testing.T) {
	t.Parallel()
	k := rsaKey("bank-1")
	e := newEnvCfg(t, withCIBAClient(func(cs *config.ClientSeed) { cs.JWKS = jwksOf(k) }))
	st, out := e.bcAuthorize("bank", "bank-secret", "request", e.cibaJWT(k, "RS256", "binding_message", "Order 4711"), "login_hint", "bob")
	if st != 200 {
		t.Fatalf("signed request: %d %v", st, out)
	}
	reqs := e.cibaRequestsOf("alice")
	if len(reqs) != 1 || reqs[0].BindingMessage != "Order 4711" || len(e.cibaRequestsOf("bob")) != 0 {
		t.Fatalf("requests %+v", reqs)
	}
}

// Spec: decoupled-flows / Invalid signed requests
func TestCIBASignedRequestInvalid(t *testing.T) {
	t.Parallel()
	k, other := rsaKey("bank-1"), rsaKey("other")
	other.kid = "bank-1"
	e := newEnvCfg(t, withCIBAClient(func(cs *config.ClientSeed) { cs.JWKS = jwksOf(k) }))
	for name, tok := range map[string]string{
		"another key": e.cibaJWT(other, "RS256"),
		"no jti":      e.cibaJWT(k, "RS256", "jti", nil),
		"no nbf":      e.cibaJWT(k, "RS256", "nbf", nil),
		"expired":     e.cibaJWT(k, "RS256", "exp", time.Now().Add(-time.Hour).Unix()),
		"other aud":   e.cibaJWT(k, "RS256", "aud", "https://other.test"),
		"other iss":   e.cibaJWT(k, "RS256", "iss", "web"),
		"tampered":    jose.Tamper(e.cibaJWT(k, "RS256")),
		"not a JWT":   "garbage",
	} {
		st, out := e.bcAuthorize("bank", "bank-secret", "request", tok)
		wantOAuthError(t, name, st, out, 400, "invalid_request")
	}
	if n := len(e.cibaRequestsOf("alice")); n != 0 {
		t.Errorf("alice has %d requests", n)
	}
}

// Spec: decoupled-flows / Signing required
func TestCIBASigningRequired(t *testing.T) {
	t.Parallel()
	rk, ek := rsaKey("bank-1"), ecKey("bank-2")
	e := newEnvCfg(t, withCIBAClient(func(cs *config.ClientSeed) {
		cs.JWKS, cs.BackchannelAuthRequestSigningAlg = jwksOf(rk, ek), "RS256"
	}))
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "alice")
	wantOAuthError(t, "unsigned", st, out, 400, "invalid_request")
	st, out = e.bcAuthorize("bank", "bank-secret", "request", e.cibaJWT(ek, "ES256"))
	wantOAuthError(t, "ES256", st, out, 400, "invalid_request")
	if st, out = e.bcAuthorize("bank", "bank-secret", "request", e.cibaJWT(rk, "RS256")); st != 200 {
		t.Fatalf("RS256: %d %v", st, out)
	}
}

// The admin client form and the test API set both client settings, and
// refuse signing without keys.
func TestCIBAClientSettingsAdminAndTestAPI(t *testing.T) {
	t.Parallel()
	k := rsaKey("bank-1")
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withAPI(c) })
	a, csrf := e.signIn("admin", "admin-pass")
	form := url.Values{"csrf": {csrf}, "redirect_uris": {"http://bank.test/cb"}, "backchannel_user_code_parameter": {"on"},
		"backchannel_authentication_request_signing_alg": {"PS256"}}
	if res, body := a.post("/admin/clients/bank", form); res.StatusCode != 400 || !strings.Contains(body, "Signed CIBA requests") {
		t.Fatalf("signing without keys: %d", res.StatusCode)
	}
	form.Set("jwks", string(jwksOf(k)))
	if res, _ := a.post("/admin/clients/bank", form); res.StatusCode != 303 {
		t.Fatalf("save: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("bank"); !c.BackchannelUserCodeParameter || c.BackchannelAuthRequestSigningAlg != "PS256" {
		t.Fatalf("stored %+v", c)
	}
	_, page := a.get("/admin/clients/bank")
	if sel, _ := selectOf(page, "backchannel_authentication_request_signing_alg"); !strings.Contains(sel, `value="PS256" selected`) {
		t.Errorf("the form does not show PS256:\n%s", sel)
	}
	if st, body := e.testAPICall("PATCH", "/test/clients/bank", apiKey, `{"backchannel_user_code_parameter": false, "backchannel_authentication_request_signing_alg": ""}`); st != 204 {
		t.Fatalf("test API: %d %s", st, body)
	}
	if c, _ := e.srv.store.Client("bank"); c.BackchannelUserCodeParameter || c.BackchannelAuthRequestSigningAlg != "" {
		t.Fatalf("after the test API %+v", c)
	}
	if st, _ := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"backchannel_authentication_request_signing_alg": "RS256"}`); st != 400 {
		t.Errorf("test API signing without keys: %d", st)
	}
}
