package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Client-Initiated Backchannel Authentication (openspec change ciba).

// withCIBA turns CIBA on and adds the confidential poll client bank and
// the public client cli.
func withCIBA(c *config.Config) {
	c.CIBA.Enabled = true
	c.Clients = append(c.Clients,
		config.ClientSeed{ClientID: "bank", ClientSecret: "bank-secret", Name: "Bank of Tests", RedirectURIs: []string{"http://bank.test/cb"}},
		config.ClientSeed{ClientID: "cli", Name: "Command line tool", Public: true})
}

// Spec: decoupled-flows / Ping client in the configuration
func TestCIBAPingClientInConfiguration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "bank", ClientSecret: "bank-secret", RedirectURIs: []string{"http://bank.test/cb"},
			BackchannelTokenDeliveryMode: "ping", BackchannelClientNotificationEndpoint: "http://bank.test/cb"})
	})
	a, _ := e.signIn("admin", "admin-pass")
	res, body := a.get("/admin/clients/bank")
	if res.StatusCode != 200 {
		t.Fatalf("client page: %d", res.StatusCode)
	}
	if !strings.Contains(body, `<option value="ping" selected>Ping`) {
		t.Errorf("the page does not show delivery mode Ping:\n%s", body)
	}
	if !strings.Contains(body, `name="backchannel_client_notification_endpoint" value="http://bank.test/cb"`) {
		t.Errorf("the page does not show the notification endpoint")
	}
	if c, _ := e.srv.store.Client("bank"); c.BackchannelTokenDeliveryMode != "ping" || c.BackchannelClientNotificationEndpoint != "http://bank.test/cb" {
		t.Errorf("stored client: %+v", c)
	}
}

// Spec: decoupled-flows / Ping client registered
func TestCIBAPingClientRegistered(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withRegistration(c) })
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://bank.test/cb"],"grant_types":["`+cibaGrantType+`"],`+
		`"backchannel_token_delivery_mode":"ping","backchannel_client_notification_endpoint":"http://bank.test/cb"}`)
	if st != http.StatusCreated {
		t.Fatalf("register: %d %v", st, out)
	}
	check := func(what string, out map[string]any) {
		t.Helper()
		if mustJSON(out["grant_types"]) != `["`+cibaGrantType+`"]` || out["backchannel_token_delivery_mode"] != "ping" ||
			out["backchannel_client_notification_endpoint"] != "http://bank.test/cb" {
			t.Errorf("%s: %v", what, out)
		}
	}
	check("registration", out)
	st, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if st != 200 {
		t.Fatalf("read: %d %v", st, read)
	}
	check("read", read)
	if c, _ := e.srv.store.Client(out["client_id"].(string)); c.BackchannelTokenDeliveryMode != "ping" || c.BackchannelClientNotificationEndpoint != "http://bank.test/cb" {
		t.Errorf("stored client: %+v", c)
	}
	// With CIBA off the grant type is not offered.
	off := newEnvCfg(t, withRegistration)
	if st, out := off.regCall("POST", "/register", "", `{"redirect_uris":["http://bank.test/cb"],"grant_types":["`+cibaGrantType+`"]}`); st != 400 || out["error"] != "invalid_client_metadata" {
		t.Errorf("CIBA grant with CIBA off: %d %v", st, out)
	}
}

// Spec: decoupled-flows / Invalid delivery settings
// (the admin form and registration; the configuration's half is in
// internal/config)
func TestCIBAInvalidDeliverySettings(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withRegistration(c) })
	a, csrf := e.signIn("admin", "admin-pass")
	for what, kv := range map[string][2]string{
		"push":                   {"push", "http://bank.test/cb"},
		"ping without endpoint":  {"ping", ""},
		"ftp endpoint":           {"ping", "ftp://bank.test/cb"},
		"endpoint with fragment": {"ping", "http://bank.test/cb#x"},
	} {
		res, body := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"newbank"}, "redirect_uris": {"http://bank.test/cb"},
			"backchannel_token_delivery_mode": {kv[0]}, "backchannel_client_notification_endpoint": {kv[1]}})
		if res.StatusCode != 400 || !strings.Contains(body, "otification endpoint") && !strings.Contains(body, "elivery mode") {
			t.Errorf("form, %s: %d\n%s", what, res.StatusCode, body)
		}
		if _, err := e.srv.store.Client("newbank"); err == nil {
			t.Fatalf("form, %s: the client was saved", what)
		}
		// Editing an existing client is refused the same way.
		if res, _ := a.post("/admin/clients/bank", url.Values{"csrf": {csrf}, "redirect_uris": {"http://bank.test/cb"},
			"backchannel_token_delivery_mode": {kv[0]}, "backchannel_client_notification_endpoint": {kv[1]}}); res.StatusCode != 400 {
			t.Errorf("form edit, %s: %d", what, res.StatusCode)
		}
		if c, _ := e.srv.store.Client("bank"); c.BackchannelTokenDeliveryMode != "" || c.BackchannelClientNotificationEndpoint != "" {
			t.Fatalf("form edit, %s: saved %+v", what, c)
		}
	}
	n := len(e.srv.store.Clients())
	for what, meta := range map[string]map[string]any{
		"push":                   {"backchannel_token_delivery_mode": "push", "backchannel_client_notification_endpoint": "http://bank.test/cb"},
		"ping without endpoint":  {"backchannel_token_delivery_mode": "ping"},
		"ftp endpoint":           {"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "ftp://bank.test/cb"},
		"endpoint with fragment": {"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "http://bank.test/cb#x"},
		"signing with HS256":     {"backchannel_authentication_request_signing_alg": "HS256", "jwks": json.RawMessage(jwksOf(rsaKey("k1")))},
		"signing without keys":   {"backchannel_authentication_request_signing_alg": "RS256"},
		"user code not boolean":  {"backchannel_user_code_parameter": "yes"},
		"mode not a string":      {"backchannel_token_delivery_mode": 7},
		"public client":          {"grant_types": []string{cibaGrantType}, "token_endpoint_auth_method": "none"},
	} {
		meta["redirect_uris"] = []string{"http://bank.test/cb"}
		body, _ := json.Marshal(meta)
		if st, out := e.regCall("POST", "/register", "", string(body)); st != 400 || out["error"] != "invalid_client_metadata" {
			t.Errorf("registration, %s: %d %v", what, st, out)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a refused registration created a client")
	}
	// A valid ping form saves, and poll keeps an endpoint.
	res, _ := a.post("/admin/clients/bank", url.Values{"csrf": {csrf}, "redirect_uris": {"http://bank.test/cb"},
		"backchannel_token_delivery_mode": {"ping"}, "backchannel_client_notification_endpoint": {"http://bank.test/cb"}})
	if c, _ := e.srv.store.Client("bank"); res.StatusCode != 303 || c.BackchannelTokenDeliveryMode != "ping" || c.BackchannelClientNotificationEndpoint != "http://bank.test/cb" {
		t.Fatalf("valid ping form: %d %+v", res.StatusCode, c)
	}
	res, _ = a.post("/admin/clients/bank", url.Values{"csrf": {csrf}, "redirect_uris": {"http://bank.test/cb"},
		"backchannel_token_delivery_mode": {"poll"}, "backchannel_client_notification_endpoint": {"http://bank.test/cb"}})
	if c, _ := e.srv.store.Client("bank"); res.StatusCode != 303 || c.BackchannelTokenDeliveryMode != "" || c.BackchannelClientNotificationEndpoint != "http://bank.test/cb" {
		t.Fatalf("valid poll form: %d %+v", res.StatusCode, c)
	}
}

// bcAuthorize posts a backchannel authentication request for client with
// its secret and the parameters in kv.
func (e *env) bcAuthorize(client, secret string, kv ...string) (int, map[string]any) {
	e.t.Helper()
	form := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	return e.tokenAt("/bc-authorize", form, client, secret)
}

// cibaStart makes bank's request for alice with scope and extra parameters
// and returns its auth_req_id.
func (e *env) cibaStart(scope string, kv ...string) string {
	e.t.Helper()
	st, out := e.bcAuthorize("bank", "bank-secret", append([]string{"scope", scope, "login_hint", "alice"}, kv...)...)
	if st != 200 {
		e.t.Fatalf("backchannel authentication: %d %v", st, out)
	}
	id, _ := out["auth_req_id"].(string)
	return id
}

// cibaRequestsOf returns copies of the stored CIBA requests for a user.
func (e *env) cibaRequestsOf(username string) []cibaRequest {
	e.t.Helper()
	u := e.user(username)
	var out []cibaRequest
	e.srv.ciba.each(func(_ string, r *cibaRequest) {
		if r.UserID == u.ID {
			out = append(out, *r)
		}
	})
	return out
}

// Spec: decoupled-flows / CIBA off
func TestCIBAOff(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "bank", ClientSecret: "bank-secret", RedirectURIs: []string{"http://bank.test/cb"}})
	})
	if st, _ := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "alice"); st != 404 {
		t.Errorf("/bc-authorize: %d, want 404", st)
	}
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.get("/account/sign-in-requests"); res.StatusCode != 404 {
		t.Errorf("/account/sign-in-requests: %d, want 404", res.StatusCode)
	}
	if _, body := b.get("/account"); strings.Contains(body, "Sign-in requests") {
		t.Error("the account navigation shows Sign-in requests")
	}
	st, out := e.tokenAt("/token", url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {"x"}}, "bank", "bank-secret")
	wantOAuthError(t, "CIBA grant off", st, out, 400, "unsupported_grant_type")
	if d := e.discovery("/.well-known/openid-configuration"); d["backchannel_authentication_endpoint"] != nil ||
		strings.Contains(mustJSON(d["grant_types_supported"]), "ciba") || d["backchannel_token_delivery_modes_supported"] != nil {
		t.Errorf("discovery mentions CIBA: %v", d)
	}
}

// Spec: decoupled-flows / Request accepted
func TestCIBARequestAccepted(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid profile", "login_hint", "alice", "binding_message", "Order 4711")
	if st != 200 {
		t.Fatalf("backchannel authentication: %d %v", st, out)
	}
	id, _ := out["auth_req_id"].(string)
	if len(id) < 40 || out["expires_in"] != float64(300) || out["interval"] != float64(5) {
		t.Errorf("response: %v", out)
	}
	reqs := e.cibaRequestsOf("alice")
	if len(reqs) != 1 || reqs[0].ClientID != "bank" || reqs[0].BindingMessage != "Order 4711" || reqs[0].Scope != "openid profile" {
		t.Fatalf("alice's requests: %+v", reqs)
	}
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.get("/account/sign-in-requests")
	if links := reReview.FindAllString(page, -1); len(links) != 1 || !strings.Contains(page, "Bank of Tests") || !strings.Contains(page, "Order 4711") {
		t.Errorf("alice's sign-in requests page:\n%s", page)
	}
	if strings.Contains(page, id) {
		t.Error("the page shows the auth_req_id")
	}
	// Each request gets its own auth_req_id.
	if again := e.cibaStart("openid"); again == id || again == "" {
		t.Errorf("a second request got the auth_req_id %q", again)
	}
}

// Spec: decoupled-flows / Requested expiry
func TestCIBARequestedExpiry(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "alice", "requested_expiry", "30")
	if st != 200 || out["expires_in"] != float64(30) {
		t.Fatalf("requested_expiry=30: %d %v", st, out)
	}
	// Longer than the configured lifetime, up to an hour, is allowed too.
	st, out = e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "alice", "requested_expiry", "3600")
	if st != 200 || out["expires_in"] != float64(3600) {
		t.Fatalf("requested_expiry=3600: %d %v", st, out)
	}
}

// Spec: decoupled-flows / Client not allowed
func TestCIBAClientNotAllowed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	for what, req := range map[string]struct{ user, pass, clientID string }{
		"no secret":      {"", "", "bank"},
		"wrong secret":   {"bank", "nope", ""},
		"unknown client": {"", "", "nobody"},
	} {
		form := url.Values{"scope": {"openid"}, "login_hint": {"alice"}}
		if req.clientID != "" {
			form.Set("client_id", req.clientID)
		}
		st, out := e.tokenAt("/bc-authorize", form, req.user, req.pass)
		wantOAuthError(t, what, st, out, 401, "invalid_client")
	}
	st, out := e.tokenAt("/bc-authorize", url.Values{"client_id": {"cli"}, "scope": {"openid"}, "login_hint": {"alice"}}, "", "")
	wantOAuthError(t, "public client", st, out, 400, "unauthorized_client")
	if reqs := e.cibaRequestsOf("alice"); len(reqs) != 0 {
		t.Errorf("requests stored: %+v", reqs)
	}
}

// idTokenFor signs an ID token as this provider would, for user and aud,
// with claims changed by kv.
func (e *env) idTokenFor(username, aud string, kv ...any) string {
	e.t.Helper()
	now := time.Now()
	c := map[string]any{"iss": e.srv.oidcIssuer, "sub": e.user(username).ID, "aud": aud, "iat": now.Add(-2 * time.Hour).Unix(),
		"exp": now.Add(-time.Hour).Unix(), "auth_time": now.Add(-2 * time.Hour).Unix()}
	for i := 0; i+1 < len(kv); i += 2 {
		c[kv[i].(string)] = kv[i+1]
	}
	typ := "JWT"
	if t, ok := c["typ"].(string); ok {
		typ = t
		delete(c, "typ")
	}
	tok, err := e.srv.keys().set.SignAlg("RS256", c, typ)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// Spec: decoupled-flows / Hint by email or ID token
func TestCIBAHintByEmailOrIDToken(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "ALICE@X.TEST", "binding_message", "by email")
	if st != 200 {
		t.Fatalf("email hint: %d %v", st, out)
	}
	st, out = e.bcAuthorize("bank", "bank-secret", "scope", "openid", "id_token_hint", e.idTokenFor("alice", "bank"), "binding_message", "by token")
	if st != 200 {
		t.Fatalf("expired ID token hint: %d %v", st, out)
	}
	// An ID token whose aud is a list naming the client is fine too.
	st, out = e.bcAuthorize("bank", "bank-secret", "scope", "openid", "id_token_hint", e.idTokenFor("alice", "", "aud", []string{"bank", "api"}, "azp", "bank"))
	if st != 200 {
		t.Fatalf("ID token with an aud list: %d %v", st, out)
	}
	msgs := map[string]bool{}
	for _, r := range e.cibaRequestsOf("alice") {
		msgs[r.BindingMessage] = true
	}
	if !msgs["by email"] || !msgs["by token"] {
		t.Errorf("alice's requests: %+v", e.cibaRequestsOf("alice"))
	}
}

// Spec: decoupled-flows / Unknown or ambiguous user
func TestCIBAUnknownOrAmbiguousUser(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withCIBA(c)
		c.Users = append(c.Users, config.UserSeed{Username: "carol", Password: "carol-pass", Email: "carol@x.test", Disabled: true})
	})
	good := e.idTokenFor("alice", "bank")
	tampered := good[:len(good)-4] + map[bool]string{true: "AAAA", false: "BBBB"}[!strings.HasSuffix(good, "AAAA")]
	for what, kv := range map[string][]string{
		"unknown user":           {"login_hint", "nobody"},
		"unknown email":          {"login_hint", "nobody@x.test"},
		"disabled user":          {"login_hint", "carol"},
		"disabled user's email":  {"login_hint", "carol@x.test"},
		"tampered ID token":      {"id_token_hint", tampered},
		"another client's token": {"id_token_hint", e.idTokenFor("alice", "web")},
		"another issuer's token": {"id_token_hint", e.idTokenFor("alice", "bank", "iss", "http://evil.test")},
		"an access token":        {"id_token_hint", e.idTokenFor("alice", "bank", "typ", "at+jwt")},
		"an unknown subject":     {"id_token_hint", e.idTokenFor("alice", "bank", "sub", "nobody")},
		"not a JWT":              {"id_token_hint", "garbage"},
	} {
		st, out := e.bcAuthorize("bank", "bank-secret", append([]string{"scope", "openid"}, kv...)...)
		wantOAuthError(t, what, st, out, 400, "unknown_user_id")
	}
	for what, kv := range map[string][]string{
		"both hints":                         {"login_hint", "alice", "id_token_hint", good},
		"no hint":                            {},
		"login_hint_token":                   {"login_hint_token", "eyJhbGciOiJub25lIn0.e30."},
		"login_hint_token with a login_hint": {"login_hint", "alice", "login_hint_token", "x"},
	} {
		st, out := e.bcAuthorize("bank", "bank-secret", append([]string{"scope", "openid"}, kv...)...)
		wantOAuthError(t, what, st, out, 400, "invalid_request")
	}
	if reqs := e.cibaRequestsOf("alice"); len(reqs) != 0 {
		t.Errorf("requests stored: %+v", reqs)
	}
}

// Spec: decoupled-flows / Invalid parameters
func TestCIBAInvalidParameters(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withCIBA(c)
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "pingbank", ClientSecret: "pingbank-secret", RedirectURIs: []string{"http://pingbank.test/cb"},
			BackchannelTokenDeliveryMode: "ping", BackchannelClientNotificationEndpoint: "http://pingbank.test/notify"})
	})
	base := []string{"scope", "openid", "login_hint", "alice"}
	for what, c := range map[string]struct {
		kv   []string
		code string
	}{
		"scope without openid":    {[]string{"scope", "profile", "login_hint", "alice"}, "invalid_scope"},
		"no scope":                {[]string{"login_hint", "alice"}, "invalid_scope"},
		"long binding message":    {append(base, "binding_message", strings.Repeat("x", 101)), "invalid_binding_message"},
		"line break in message":   {append(base, "binding_message", "Order\n4711"), "invalid_binding_message"},
		"requested_expiry=0":      {append(base, "requested_expiry", "0"), "invalid_request"},
		"requested_expiry=abc":    {append(base, "requested_expiry", "abc"), "invalid_request"},
		"requested_expiry=3601":   {append(base, "requested_expiry", "3601"), "invalid_request"},
		"requested_expiry=-5":     {append(base, "requested_expiry", "-5"), "invalid_request"},
		"user_code":               {append(base, "user_code", "1234"), "invalid_request"},
		"long notification token": {append(base, "client_notification_token", strings.Repeat("t", 1025)), "invalid_request"},
	} {
		st, out := e.bcAuthorize("bank", "bank-secret", c.kv...)
		wantOAuthError(t, what, st, out, 400, c.code)
	}
	st, out := e.bcAuthorize("pingbank", "pingbank-secret", base...)
	wantOAuthError(t, "ping client without client_notification_token", st, out, 400, "invalid_request")
	if reqs := e.cibaRequestsOf("alice"); len(reqs) != 0 {
		t.Errorf("requests stored: %+v", reqs)
	}
	// A message of 100 characters, any letters, is fine.
	msg := strings.Repeat("ø", 100)
	if st, out := e.bcAuthorize("bank", "bank-secret", append(base, "binding_message", msg)...); st != 200 {
		t.Errorf("binding message of 100 characters: %d %v", st, out)
	}
	if st, out := e.bcAuthorize("pingbank", "pingbank-secret", append(base, "client_notification_token", "t0k3n")...); st != 200 {
		t.Errorf("ping client with a token: %d %v", st, out)
	}
}

// cibaPoll sends the CIBA grant for bank.
func (e *env) cibaPoll(authReqID string) (int, map[string]any) {
	e.t.Helper()
	return e.cibaPollAs("bank", "bank-secret", authReqID)
}

func (e *env) cibaPollAs(client, secret, authReqID string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt("/token", url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {authReqID}}, client, secret)
}

// setCIBA changes the CIBA request behind an auth_req_id directly.
func (e *env) setCIBA(authReqID string, fn func(r *cibaRequest)) {
	e.t.Helper()
	if !e.srv.ciba.update(authReqID, fn) {
		e.t.Fatalf("no CIBA request %q", authReqID)
	}
}

// cibaApproveDirect marks a request allowed by alice without the browser.
func (e *env) cibaApproveDirect(authReqID string) {
	e.t.Helper()
	e.setCIBA(authReqID, func(r *cibaRequest) {
		r.Status, r.AuthTime, r.AMR = cibaApproved, time.Now(), []string{"pwd"}
	})
}

// Spec: decoupled-flows / CIBA polling too fast
func TestCIBAPollingTooFast(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	clk := e.clock()
	id := e.cibaStart("openid")
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "first poll", st, out, 400, "authorization_pending")
	clk.add(time.Second)
	st, out = e.cibaPoll(id)
	wantOAuthError(t, "poll after 1s", st, out, 400, "slow_down")
	clk.add(6 * time.Second)
	st, out = e.cibaPoll(id)
	wantOAuthError(t, "poll 6s later, interval now 10s", st, out, 400, "slow_down")
	clk.add(15 * time.Second)
	st, out = e.cibaPoll(id)
	wantOAuthError(t, "poll after the new interval", st, out, 400, "authorization_pending")
}

// Spec: decoupled-flows / CIBA request expired
func TestCIBARequestExpired(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	clk := e.clock()
	id := e.cibaStart("openid", "requested_expiry", "2")
	clk.add(3 * time.Second)
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after the expiry", st, out, 400, "expired_token")
	if reqs := e.cibaRequestsOf("alice"); len(reqs) != 0 {
		t.Errorf("the expired request is still listed: %+v", reqs)
	}
}

// Spec: decoupled-flows / Request redeemed twice or by another client
func TestCIBARedeemedTwiceOrByAnotherClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	clk := e.clock()
	first := e.cibaStart("openid")
	e.cibaApproveDirect(first)
	if st, out := e.cibaPoll(first); st != 200 || out["id_token"] == nil {
		t.Fatalf("approved request: %d %v", st, out)
	}
	clk.add(10 * time.Second)
	st, out := e.cibaPoll(first)
	wantOAuthError(t, "request redeemed twice", st, out, 400, "invalid_grant")

	second := e.cibaStart("openid")
	e.cibaApproveDirect(second)
	st, out = e.cibaPollAs("web", "web-secret", second)
	wantOAuthError(t, "another client's request", st, out, 400, "invalid_grant")
	st, out = e.cibaPoll("no-such-request")
	wantOAuthError(t, "unknown auth_req_id", st, out, 400, "invalid_grant")
	if st, out := e.cibaPoll(second); st != 200 || out["access_token"] == nil {
		t.Fatalf("bank redeems the second: %d %v", st, out)
	}
}

var reReview = regexp.MustCompile(`href="(/account/sign-in-requests/[^"]+)"`)

// review opens the first request on the browser's Sign-in requests page
// and follows the IdP's redirects; it returns the response and page.
func (b *browser) review() (*http.Response, string) {
	b.e.t.Helper()
	_, list := b.get("/account/sign-in-requests")
	return b.follow(b.get(match(b.e.t, reReview, list)))
}

// answerCIBA posts an answer on a review page with csrf ("" for none).
func (b *browser) answerCIBA(path, csrf, decision string) (*http.Response, string) {
	form := url.Values{"decision": {decision}}
	if csrf != "" {
		form.Set("csrf", csrf)
	}
	return b.post(path, form)
}

var reReviewForm = regexp.MustCompile(`action="(/account/sign-in-requests/[^"]+)"`)

// allowFirst signs alice in, reviews her first request and allows it.
func (e *env) allowFirst() (*browser, string) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	res, page := b.review()
	if res.StatusCode != 200 {
		e.t.Fatalf("review: %d\n%s", res.StatusCode, page)
	}
	res, body := b.answerCIBA(match(e.t, reReviewForm, page), match(e.t, reCSRF, page), "allow")
	if res.StatusCode != 200 || !strings.Contains(body, "is signed in") {
		e.t.Fatalf("allow: %d\n%s", res.StatusCode, body)
	}
	return b, body
}

// Spec: decoupled-flows / Allow on the account page
func TestCIBAAllowOnAccountPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	id := e.cibaStart("openid", "binding_message", "Order 4711")
	b, _ := e.signIn("alice", "alice-pass")
	_, list := b.get("/account/sign-in-requests")
	if !strings.Contains(list, "Bank of Tests") || !strings.Contains(list, "Order 4711") || !strings.Contains(list, "min left") {
		t.Fatalf("list:\n%s", list)
	}
	if _, acct := b.get("/account"); !strings.Contains(acct, `href="/account/sign-in-requests"`) || !strings.Contains(acct, "Sign-in requests") {
		t.Error("the account navigation has no Sign-in requests")
	}
	res, page := b.review()
	if res.StatusCode != 200 || !strings.Contains(page, "Bank of Tests") || !strings.Contains(page, "Order 4711") || strings.Contains(page, id) {
		t.Fatalf("review page: %d\n%s", res.StatusCode, page)
	}
	res, body := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "allow")
	if res.StatusCode != 200 || !strings.Contains(body, "Bank of Tests is signed in") {
		t.Fatalf("allow: %d\n%s", res.StatusCode, body)
	}
	if _, list := b.get("/account/sign-in-requests"); reReview.MatchString(list) || strings.Contains(list, "Order 4711") {
		t.Errorf("the list after Allow:\n%s", list)
	}
	if r := e.cibaRequestsOf("alice"); len(r) != 1 || r[0].Status != cibaApproved {
		t.Errorf("request after Allow: %+v", r)
	}
}

// Spec: decoupled-flows / Deny on the account page
func TestCIBADenyOnAccountPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	id := e.cibaStart("openid")
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.review()
	res, body := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "deny")
	if res.StatusCode != 200 || !strings.Contains(body, "request was denied") {
		t.Fatalf("deny: %d\n%s", res.StatusCode, body)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after deny", st, out, 400, "access_denied")
	// Answered: the review page is gone.
	if res, _ := b.get(match(t, reReviewForm, page)); res.StatusCode != 404 {
		t.Errorf("review after the answer: %d, want 404", res.StatusCode)
	}
}

// Spec: decoupled-flows / Answer refused
func TestCIBAAnswerRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	id := e.cibaStart("openid")
	path := "/account/sign-in-requests/" + e.cibaRequestsOf("alice")[0].ID
	bob := e.bobSession()
	if res, _ := bob.get(path); res.StatusCode != 404 {
		t.Errorf("bob opens alice's review page: %d, want 404", res.StatusCode)
	}
	_, bobPage := bob.get("/account")
	if res, _ := bob.answerCIBA(path, match(t, reCSRF, bobPage), "allow"); res.StatusCode != 404 {
		t.Errorf("bob allows alice's request: %d, want 404", res.StatusCode)
	}
	alice, _ := e.signIn("alice", "alice-pass")
	if res, _ := alice.answerCIBA(path, "", "allow"); res.StatusCode != 403 {
		t.Errorf("Allow without the CSRF token: %d, want 403", res.StatusCode)
	}
	if res, _ := e.browser().answerCIBA(path, "x", "allow"); res.StatusCode != 401 {
		t.Errorf("Allow without a session: %d, want 401", res.StatusCode)
	}
	// Unknown requests are the same 404.
	if res, _ := alice.get("/account/sign-in-requests/nope"); res.StatusCode != 404 {
		t.Errorf("unknown request: %d, want 404", res.StatusCode)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after refused answers", st, out, 400, "authorization_pending")
}

// bobSession signs bob in with his password and TOTP code.
func (e *env) bobSession() *browser {
	e.t.Helper()
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	_, body = b.follow(b.password(body, "bob", "bob-pass"))
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(e.t, reFlow, body)}, "code": {bobCode()}}))
	if res.StatusCode != 200 {
		e.t.Fatalf("bob's sign-in: %d", res.StatusCode)
	}
	return b
}

// Spec: decoupled-flows / Only the user's own requests
func TestCIBAOnlyOwnRequests(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	aliceID := e.cibaStart("openid", "binding_message", "for alice")
	st, out := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "bob", "binding_message", "for bob")
	if st != 200 {
		t.Fatalf("bob's request: %d %v", st, out)
	}
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.get("/account/sign-in-requests")
	if n := len(reReview.FindAllString(page, -1)); n != 1 || !strings.Contains(page, "for alice") || strings.Contains(page, "for bob") {
		t.Errorf("alice sees %d requests:\n%s", n, page)
	}
	if strings.Contains(page, aliceID) || strings.Contains(page, out["auth_req_id"].(string)) {
		t.Error("the page shows an auth_req_id")
	}
	res, _ := e.browser().get("/account/sign-in-requests")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Errorf("without a session: %d -> %q, want the sign-in page", res.StatusCode, res.Header.Get("Location"))
	}
}

// Spec: decoupled-flows / Pending then tokens (CIBA)
func TestCIBAPendingThenTokens(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	clk := e.clock()
	id := e.cibaStart("openid profile offline_access")
	st, tok := e.cibaPoll(id)
	wantOAuthError(t, "poll before the answer", st, tok, 400, "authorization_pending")
	e.allowFirst()
	clk.add(5 * time.Second)
	st, tok = e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll after allow: %d %v", st, tok)
	}
	alice := e.user("alice")
	c := e.idClaims(tok["id_token"].(string))
	if c["sub"] != alice.ID || c["aud"] != "bank" || c["preferred_username"] != "alice" || amrOf(c) != "pwd" {
		t.Errorf("ID token: %v", c)
	}
	if _, has := c["nonce"]; has {
		t.Errorf("ID token has a nonce: %v", c["nonce"])
	}
	if st, info := e.userinfo(tok["access_token"].(string)); st != 200 || info["sub"] != alice.ID {
		t.Errorf("userinfo: %d %v", st, info)
	}
	rt, _ := tok["refresh_token"].(string)
	if st, out := e.tokenAt("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "bank", "bank-secret"); st != 200 || out["access_token"] == nil {
		t.Errorf("refresh: %d %v", st, out)
	}
}

// withCIBAClient is withCIBA with a change to the client bank.
func withCIBAClient(change func(*config.ClientSeed)) func(*config.Config) {
	return func(c *config.Config) {
		withCIBA(c)
		for i := range c.Clients {
			if c.Clients[i].ClientID == "bank" {
				change(&c.Clients[i])
			}
		}
	}
}

// Spec: decoupled-flows / Second factor before review
func TestCIBASecondFactorBeforeReview(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	id := e.cibaStart("openid", "acr_values", "mfa")
	b := e.passwordSession()
	res, body := b.review()
	if res.StatusCode != 200 || !strings.Contains(body, "authenticator app") || reReviewForm.MatchString(body) {
		t.Fatalf("expected the second-factor step, got %d:\n%s", res.StatusCode, body)
	}
	res, page := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	if res.StatusCode != 200 || !reReviewForm.MatchString(page) {
		t.Fatalf("expected the review page, got %d:\n%s", res.StatusCode, page)
	}
	if res, body := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "allow"); res.StatusCode != 200 || !strings.Contains(body, "is signed in") {
		t.Fatalf("allow: %d\n%s", res.StatusCode, body)
	}
	st, tok := e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["acr"] != "mfa" || !strings.Contains(amrOf(c), "otp") {
		t.Errorf("amr %v, acr %v", c["amr"], c["acr"])
	}
	// Without acr_values the password session is enough.
	e = newEnvCfg(t, withCIBA)
	e.cibaStart("openid", "binding_message", "plain")
	plain := e.passwordSession()
	if _, body := plain.review(); !reReviewForm.MatchString(body) {
		t.Errorf("expected the review page without acr_values:\n%s", body)
	}
}

// A password-only session cannot allow a request that needs a second
// factor by posting the answer directly.
func TestCIBAAnswerNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.MFA = "required" }))
	id := e.cibaStart("openid")
	b := e.passwordSession()
	_, acct := b.get("/account")
	path := "/account/sign-in-requests/" + e.cibaRequestsOf("alice")[0].ID
	res, _ := b.answerCIBA(path, match(t, reCSRF, acct), "allow")
	wantRedirect(t, "allow without a second factor", res, path)
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after the refused allow", st, out, 400, "authorization_pending")
}

// Spec: decoupled-flows / Step-up cancelled
func TestCIBAStepUpCancelled(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	id := e.cibaStart("openid", "acr_values", "mfa")
	b := e.passwordSession()
	if _, body := b.review(); !strings.Contains(body, "authenticator app") {
		t.Fatalf("expected the second-factor step:\n%s", body)
	}
	res, body := b.follow(b.cancel())
	if res.StatusCode != 200 || !strings.Contains(body, "request was denied") {
		t.Errorf("cancel: %d\n%s", res.StatusCode, body)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after cancel", st, out, 400, "access_denied")
}

// Spec: decoupled-flows / Consent on the review page
func TestCIBAConsentOnReviewPage(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.Consent = true }))
	e.cibaStart("openid email")
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.review()
	if !strings.Contains(page, "Sign you in") || !strings.Contains(page, "Your email address") {
		t.Fatalf("the review page does not list the scopes:\n%s", page)
	}
	if res, _ := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	if got := e.consentScopes("alice", "bank"); !slices.Contains(got, "openid") || !slices.Contains(got, "email") {
		t.Fatalf("stored consent: %v", got)
	}
	// Once agreed, the page no longer lists the scopes.
	e.cibaStart("openid email")
	if _, page := b.review(); !reReviewForm.MatchString(page) || strings.Contains(page, "Your email address") {
		t.Errorf("review page after consent:\n%s", page)
	}
}

// Spec: decoupled-flows / Review with some scopes
func TestCIBAReviewSomeScopes(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.Consent = true }))
	id := e.cibaStart("openid email offline_access")
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.review()
	form := url.Values{"csrf": {match(t, reCSRF, page)}, "decision": {"allow"}, "scope_choice": {"1"}, "scope": {"offline_access", "groups"}}
	if res, _ := b.post(match(t, reReviewForm, page), form); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	st, tok := e.cibaPoll(id)
	if st != 200 || tok["scope"] != "openid offline_access" {
		t.Fatalf("poll: %d %v", st, tok)
	}
	if got := strings.Join(e.consentScopes("alice", "bank"), " "); got != "offline_access openid" {
		t.Errorf("stored consent: %q", got)
	}
}

// A consent that cannot be saved leaves the request waiting.
func TestCIBAConsentNotSaved(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) {
		c.InMemory, c.DataDir = false, dir
		withCIBAClient(func(c *config.ClientSeed) { c.Consent = true })(c)
	})
	id := e.cibaStart("openid email")
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.review()
	tmp := filepath.Join(dir, "store.json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if res, _ := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "allow"); res.StatusCode != 500 {
		t.Errorf("allow while the store cannot be written: %d, want 500", res.StatusCode)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after a failed save", st, out, 400, "authorization_pending")
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if res, body := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "allow"); res.StatusCode != 200 || !strings.Contains(body, "is signed in") {
		t.Errorf("allow after recovery: %d", res.StatusCode)
	}
}

// Spec: decoupled-flows / Token fault applies to CIBA
func TestCIBATokenFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.Fault = "expired" }))
	id := e.cibaStart("openid")
	e.cibaApproveDirect(id)
	st, tok := e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	_, c, err := e.srv.keys().set.Verify(tok["id_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if exp, _ := c["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Errorf("ID token exp %v is not in the past", c["exp"])
	}
}

// Spec: decoupled-flows / DPoP-bound CIBA tokens
func TestCIBADPoP(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBA)
	k := dpopEC()
	id := e.cibaStart("openid")
	e.cibaApproveDirect(id)
	st, _, out := e.dpopToken("/token", url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {id}}, "bank", "bank-secret", e.proof(k, "POST", "/token"))
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("poll with a proof: %d %v", st, out)
	}
	if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
		t.Errorf("cnf.jkt %q, want %q", jkt, k.thumb())
	}
	// A client that requires DPoP must send a proof, also for CIBA.
	req := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.DPoPBoundAccessTokens = true }))
	id = req.cibaStart("openid")
	req.cibaApproveDirect(id)
	st, out2 := req.cibaPoll(id)
	wantOAuthError(t, "poll without a proof", st, out2, 400, "invalid_dpop_proof")
}

// pingApp is a ping client's notification endpoint that records what it
// receives.
type pingApp struct {
	ts       *httptest.Server
	mu       sync.Mutex
	reqs     []pingRequest
	status   int
	delay    time.Duration
	redirect bool // answer 302 to another path of the app instead
}

type pingRequest struct {
	Method, Path, ContentType, Authorization, AuthReqID string
	Header                                              http.Header
}

func newPingApp(t *testing.T) *pingApp {
	t.Helper()
	a := &pingApp{status: 204}
	a.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			AuthReqID string `json:"auth_req_id"`
		}
		json.NewDecoder(r.Body).Decode(&body)
		a.mu.Lock()
		a.reqs = append(a.reqs, pingRequest{r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("Authorization"), body.AuthReqID, r.Header.Clone()})
		status, delay, redirect := a.status, a.delay, a.redirect
		a.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
			}
		}
		if redirect {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(a.ts.Close)
	return a
}

func (a *pingApp) uri() string { return a.ts.URL + "/ciba" }

func (a *pingApp) set(f func(a *pingApp)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

func (a *pingApp) received() []pingRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]pingRequest(nil), a.reqs...)
}

// one returns the only notification received, failing otherwise.
func (a *pingApp) one(t *testing.T) pingRequest {
	t.Helper()
	r := a.received()
	if len(r) != 1 {
		t.Fatalf("endpoint received %d requests, want 1: %+v", len(r), r)
	}
	return r[0]
}

// withPing adds the ping client id (secret id+"-secret") notified at app,
// with the fault.
func withPing(id string, app *pingApp, fault string) func(*config.Config) {
	return func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: id, ClientSecret: id + "-secret", Name: id, RedirectURIs: []string{"http://" + id + ".test/cb"},
			BackchannelTokenDeliveryMode: "ping", BackchannelClientNotificationEndpoint: app.uri(), Fault: fault})
	}
}

// pingStart makes a request of a ping client for alice with the
// notification token and returns its auth_req_id.
func (e *env) pingStart(client, token string) string {
	e.t.Helper()
	st, out := e.bcAuthorize(client, client+"-secret", "scope", "openid", "login_hint", "alice", "client_notification_token", token)
	if st != 200 {
		e.t.Fatalf("backchannel authentication of %s: %d %v", client, st, out)
	}
	return out["auth_req_id"].(string)
}

// Spec: decoupled-flows / Ping after Allow
func TestCIBAPingAfterAllow(t *testing.T) {
	t.Parallel()
	app := newPingApp(t)
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withPing("pingbank", app, "")(c) })
	id := e.pingStart("pingbank", "t0k3n")
	if n := len(app.received()); n != 0 {
		t.Fatalf("notified before the answer: %d", n)
	}
	e.allowFirst()
	got := app.one(t)
	if got.Method != "POST" || got.Path != "/ciba" || got.ContentType != "application/json" || got.Authorization != "Bearer t0k3n" || got.AuthReqID != id {
		t.Errorf("notification: %+v", got)
	}
	if st, tok := e.cibaPollAs("pingbank", "pingbank-secret", id); st != 200 || tok["id_token"] == nil {
		t.Errorf("poll after the ping: %d %v", st, tok)
	}
}

// Spec: decoupled-flows / Ping after Deny
func TestCIBAPingAfterDeny(t *testing.T) {
	t.Parallel()
	app := newPingApp(t)
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withPing("pingbank", app, "")(c) })
	id := e.pingStart("pingbank", "t0k3n")
	b, _ := e.signIn("alice", "alice-pass")
	_, page := b.review()
	if res, _ := b.answerCIBA(match(t, reReviewForm, page), match(t, reCSRF, page), "deny"); res.StatusCode != 200 {
		t.Fatalf("deny: %d", res.StatusCode)
	}
	if got := app.one(t); got.AuthReqID != id || got.Authorization != "Bearer t0k3n" {
		t.Errorf("notification: %+v", got)
	}
	st, out := e.cibaPollAs("pingbank", "pingbank-secret", id)
	wantOAuthError(t, "poll after deny", st, out, 400, "access_denied")
}

// Spec: decoupled-flows / Notification not delivered
func TestCIBANotificationNotDelivered(t *testing.T) {
	t.Parallel()
	for what, f := range map[string]func(a *pingApp){
		"500":      func(a *pingApp) { a.status = 500 },
		"redirect": func(a *pingApp) { a.redirect = true },
		"timeout":  func(a *pingApp) { a.delay = 2 * time.Second },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			app := newPingApp(t)
			app.set(f)
			e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withPing("pingbank", app, "")(c) })
			e.srv.bclTimeout.Store(int64(200 * time.Millisecond))
			id := e.pingStart("pingbank", "t0k3n")
			e.allowFirst() // fails unless the page says the app is signed in
			if got := app.one(t); got.Path != "/ciba" {
				t.Errorf("notification: %+v", got)
			}
			if st, tok := e.cibaPollAs("pingbank", "pingbank-secret", id); st != 200 || tok["id_token"] == nil {
				t.Errorf("poll: %d %v", st, tok)
			}
		})
	}
}

// Spec: decoupled-flows / Poll clients not notified
func TestCIBAPollClientsNotNotified(t *testing.T) {
	t.Parallel()
	app := newPingApp(t)
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.BackchannelClientNotificationEndpoint = app.uri() }))
	id := e.cibaStart("openid", "client_notification_token", "t0k3n")
	e.allowFirst()
	if r := app.received(); len(r) != 0 {
		t.Errorf("a poll client was notified: %+v", r)
	}
	if st, tok := e.cibaPoll(id); st != 200 || tok["id_token"] == nil {
		t.Errorf("poll: %d %v", st, tok)
	}
}

// Spec: decoupled-flows / Broken pings
func TestCIBABrokenPings(t *testing.T) {
	t.Parallel()
	wrong, missing := newPingApp(t), newPingApp(t)
	e := newEnvCfg(t, func(c *config.Config) {
		withCIBA(c)
		withPing("wrongbank", wrong, "ciba_ping_wrong_token")(c)
		withPing("silentbank", missing, "ciba_ping_missing")(c)
	})
	wrongID := e.pingStart("wrongbank", "t0k3n")
	e.allowFirst()
	silentID := e.pingStart("silentbank", "t0k3n")
	e.allowFirst()
	got := wrong.one(t)
	if got.Authorization == "Bearer t0k3n" || !strings.HasPrefix(got.Authorization, "Bearer ") || len(got.Authorization) < len("Bearer ")+16 || got.AuthReqID != wrongID {
		t.Errorf("ciba_ping_wrong_token sent %+v", got)
	}
	if r := missing.received(); len(r) != 0 {
		t.Errorf("ciba_ping_missing sent %+v", r)
	}
	for client, id := range map[string]string{"wrongbank": wrongID, "silentbank": silentID} {
		st, tok := e.cibaPollAs(client, client+"-secret", id)
		if st != 200 {
			t.Fatalf("%s poll: %d %v", client, st, tok)
		}
		// The tokens are valid: the faults leave them alone.
		if c := e.idClaims(tok["id_token"].(string)); c["aud"] != client {
			t.Errorf("%s ID token: %v", client, c)
		}
	}
}

// Spec: decoupled-flows / Token faults leave pings alone
func TestCIBATokenFaultsLeavePingsAlone(t *testing.T) {
	t.Parallel()
	app := newPingApp(t)
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); withPing("pingbank", app, "expired")(c) })
	id := e.pingStart("pingbank", "t0k3n")
	e.allowFirst()
	if got := app.one(t); got.Authorization != "Bearer t0k3n" || got.AuthReqID != id {
		t.Errorf("notification: %+v", got)
	}
	st, tok := e.cibaPollAs("pingbank", "pingbank-secret", id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	_, c, err := e.srv.keys().set.Verify(tok["id_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if exp, _ := c["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Errorf("ID token exp %v is not in the past", c["exp"])
	}
}

// testAPIGet sends a GET to a test API path with the key ("" for none).
func (e *env) testAPIGet(path, key string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func withCIBAAPI(c *config.Config) { withCIBA(c); withAPI(c) }

// Spec: decoupled-flows / CI lists requests
func TestCIBATestAPIList(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	id := e.cibaStart("openid profile", "binding_message", "Order 4711")
	st, body := e.testAPIGet("/test/ciba?username=alice", apiKey)
	if st != 200 {
		t.Fatalf("list: %d %s", st, body)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("list %s: %v", body, err)
	}
	if len(list) != 1 || list[0]["auth_req_id"] != id || list[0]["client_id"] != "bank" || list[0]["binding_message"] != "Order 4711" ||
		list[0]["scope"] != "openid profile" {
		t.Fatalf("list: %v", list)
	}
	if exp, err := time.Parse(time.RFC3339, list[0]["expires_at"].(string)); err != nil || exp.Before(time.Now().Add(4*time.Minute)) {
		t.Errorf("expires_at %v: %v", list[0]["expires_at"], err)
	}
	// bob has none: an empty list.
	if st, body := e.testAPIGet("/test/ciba?username=bob", apiKey); st != 200 || strings.TrimSpace(body) != "[]" {
		t.Errorf("bob's list: %d %s", st, body)
	}
}

// Spec: decoupled-flows / List refused
func TestCIBATestAPIListRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	if st, body := e.testAPIGet("/test/ciba?username=nobody", apiKey); st != 404 {
		t.Errorf("unknown user: %d %s", st, body)
	}
	if st, body := e.testAPIGet("/test/ciba?username=alice", ""); st != 401 {
		t.Errorf("without the key: %d %s", st, body)
	}
	off := newEnvCfg(t, withAPI)
	if st, body := off.testAPIGet("/test/ciba?username=alice", apiKey); st != 404 {
		t.Errorf("CIBA off: %d %s", st, body)
	}
	for _, p := range []string{"/test/ciba/approve", "/test/ciba/deny"} {
		if st, _ := off.testAPI(p, apiKey, `{"auth_req_id":"x"}`); st != 404 {
			t.Errorf("%s with CIBA off: %d", p, st)
		}
	}
}

// Spec: decoupled-flows / CI approves a request
func TestCIBATestAPIApprove(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	id := e.cibaStart("openid")
	if st, body := e.testAPI("/test/ciba/approve", apiKey, `{"auth_req_id":"`+id+`"}`); st != 204 {
		t.Fatalf("approve: %d %s", st, body)
	}
	st, tok := e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if amrOf(c) != "pwd" || c["sid"] != nil || c["sub"] != e.user("alice").ID {
		t.Errorf("ID token: %v", c)
	}
	// amr may be given, and a request needing a second factor gets pwd
	// and otp by default.
	id = e.cibaStart("openid")
	if st, body := e.testAPI("/test/ciba/approve", apiKey, `{"auth_req_id":"`+id+`","amr":["hwk","user"]}`); st != 204 {
		t.Fatalf("approve with amr: %d %s", st, body)
	}
	if _, tok := e.cibaPoll(id); amrOf(e.idClaims(tok["id_token"].(string))) != "hwk,user,mfa" {
		t.Errorf("amr: %v", e.idClaims(tok["id_token"].(string))["amr"])
	}
	id = e.cibaStart("openid", "acr_values", "mfa")
	if st, body := e.testAPI("/test/ciba/approve", apiKey, `{"auth_req_id":"`+id+`"}`); st != 204 {
		t.Fatalf("approve an MFA request: %d %s", st, body)
	}
	if _, tok := e.cibaPoll(id); amrOf(e.idClaims(tok["id_token"].(string))) != "pwd,otp,mfa" {
		t.Errorf("default amr of an MFA request: %v", e.idClaims(tok["id_token"].(string))["amr"])
	}
}

// Spec: decoupled-flows / CI denies a request
func TestCIBATestAPIDeny(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	id := e.cibaStart("openid")
	if st, body := e.testAPI("/test/ciba/deny", apiKey, `{"auth_req_id":"`+id+`"}`); st != 204 {
		t.Fatalf("deny: %d %s", st, body)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after deny", st, out, 400, "access_denied")
}

// Spec: decoupled-flows / Test API refuses
func TestCIBATestAPIRefuses(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	id := e.cibaStart("openid", "acr_values", "mfa")
	answered := e.cibaStart("openid")
	if st, body := e.testAPI("/test/ciba/deny", apiKey, `{"auth_req_id":"`+answered+`"}`); st != 204 {
		t.Fatalf("deny: %d %s", st, body)
	}
	for what, c := range map[string]struct {
		path, key, body string
		status          int
	}{
		"amr without a second factor": {"/test/ciba/approve", apiKey, `{"auth_req_id":"` + id + `","amr":["pwd"]}`, 400},
		"unknown amr":                 {"/test/ciba/approve", apiKey, `{"auth_req_id":"` + id + `","amr":["sms"]}`, 400},
		"unknown field":               {"/test/ciba/approve", apiKey, `{"auth_req_id":"` + id + `","sid":"x"}`, 400},
		"unknown auth_req_id":         {"/test/ciba/approve", apiKey, `{"auth_req_id":"nope"}`, 404},
		"answered request":            {"/test/ciba/approve", apiKey, `{"auth_req_id":"` + answered + `"}`, 404},
		"deny an answered request":    {"/test/ciba/deny", apiKey, `{"auth_req_id":"` + answered + `"}`, 404},
		"without the key":             {"/test/ciba/approve", "", `{"auth_req_id":"` + id + `"}`, 401},
		"deny without the key":        {"/test/ciba/deny", "", `{"auth_req_id":"` + id + `"}`, 401},
	} {
		st, body := e.testAPI(c.path, c.key, c.body)
		if st != c.status {
			t.Errorf("%s: %d %s, want %d", what, st, body, c.status)
		}
		if c.status == 400 && !strings.Contains(body, `"invalid_request"`) {
			t.Errorf("%s: %s", what, body)
		}
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "poll after refused calls", st, out, 400, "authorization_pending")
}

// Spec: decoupled-flows / Discovery lists CIBA
func TestCIBADiscovery(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withCIBA(c) })
	d := e.discovery("/.well-known/openid-configuration")
	wantCIBADiscovery(t, "root", e, d)
	if got := mustJSON(d["backchannel_authentication_request_signing_alg_values_supported"]); got != mustJSON(jose.ClientAlgs) {
		t.Errorf("root discovery signing algorithms %s", got)
	}
	// Entra has no CIBA: its tenant document lists none of it.
	td := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	if has := discoveryHas(td, "backchannel_authentication_endpoint", "backchannel_token_delivery_modes_supported",
		"backchannel_user_code_parameter_supported", "backchannel_authentication_request_signing_alg_values_supported"); has != nil || strings.Contains(mustJSON(td["grant_types_supported"]), cibaGrantType) {
		t.Errorf("tenant discovery lists CIBA: %v %v", has, td["grant_types_supported"])
	}
	if st, _ := e.bcAuthorize("bank", "bank-secret", "scope", "openid", "login_hint", "alice"); st != 200 {
		t.Fatalf("root endpoint: %d", st)
	}
	if st, _ := e.tokenAt("/"+tenant+"/bc-authorize", url.Values{"scope": {"openid"}, "login_hint": {"alice"}}, "bank", "bank-secret"); st != 404 {
		t.Errorf("tenant alias: %d, want 404", st)
	}
}

// wantCIBADiscovery checks that a discovery document lists CIBA.
func wantCIBADiscovery(t *testing.T, what string, e *env, d map[string]any) {
	t.Helper()
	if d["backchannel_authentication_endpoint"] != e.ts.URL+"/bc-authorize" || mustJSON(d["backchannel_token_delivery_modes_supported"]) != `["poll","ping"]` ||
		d["backchannel_user_code_parameter_supported"] != true || !strings.Contains(mustJSON(d["grant_types_supported"]), `"`+cibaGrantType+`"`) {
		t.Errorf("%s: %v %v %v %v", what, d["backchannel_authentication_endpoint"], d["backchannel_token_delivery_modes_supported"],
			d["backchannel_user_code_parameter_supported"], d["grant_types_supported"])
	}
}

// Spec: decoupled-flows / Provider with CIBA
func TestCIBAProviderDiscovery(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, withCIBA)
	wantCIBADiscovery(t, "Auth0 discovery", e, e.discovery("/.well-known/openid-configuration"))
}

// Spec: decoupled-flows / Reset with a CIBA request
func TestCIBAReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withCIBAAPI)
	id := e.cibaStart("openid")
	e.cibaApproveDirect(id)
	waiting := e.cibaStart("openid")
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "approved request after reset", st, out, 400, "invalid_grant")
	st, out = e.cibaPoll(waiting)
	wantOAuthError(t, "waiting request after reset", st, out, 400, "invalid_grant")
	n := 0
	e.srv.cibaIDs.each(func(string, string) { n++ })
	if n != 0 {
		t.Errorf("%d handles left after reset", n)
	}
}

// Spec: decoupled-flows / Reset that cannot be saved keeps CIBA requests
func TestCIBAResetNotSaved(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) { c.InMemory, c.DataDir = false, dir; withCIBAAPI(c) })
	id := e.cibaStart("openid")
	tmp := filepath.Join(dir, "store.json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmp)
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 500 {
		t.Fatalf("reset with an unwritable store: %d, want 500", st)
	}
	st, out := e.cibaPoll(id)
	wantOAuthError(t, "request after a failed reset", st, out, 400, "authorization_pending")
}

// Spec: decoupled-flows / Logout notifies the CIBA client
func TestCIBALogoutNotifiesClient(t *testing.T) {
	t.Parallel()
	bcl := newBCLApp(t)
	e := newEnvCfg(t, withCIBAClient(func(c *config.ClientSeed) { c.BackchannelLogoutURI = bcl.uri() }))
	id := e.cibaStart("openid")
	b, _ := e.allowFirst()
	st, tok := e.cibaPoll(id)
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	sid := e.idClaims(tok["id_token"].(string))["sid"]
	if sid == nil || sid == "" {
		t.Fatalf("the ID token has no sid: %v", tok)
	}
	b.signOut("/logout")
	if c := payload(t, bcl.token(t)); c["sid"] != sid || c["aud"] != "bank" {
		t.Errorf("logout token sid %v aud %v, want sid %v", c["sid"], c["aud"], sid)
	}
}

// Spec: decoupled-flows / Test API approval has no session
func TestCIBATestAPIApprovalHasNoSession(t *testing.T) {
	t.Parallel()
	bcl := newBCLApp(t)
	e := newEnvCfg(t, func(c *config.Config) {
		withCIBAAPI(c)
		withCIBAClient(func(c *config.ClientSeed) { c.BackchannelLogoutURI = bcl.uri() })(c)
	})
	b, _ := e.signIn("alice", "alice-pass")
	id := e.cibaStart("openid")
	if st, body := e.testAPI("/test/ciba/approve", apiKey, `{"auth_req_id":"`+id+`"}`); st != 204 {
		t.Fatalf("approve: %d %s", st, body)
	}
	if st, tok := e.cibaPoll(id); st != 200 || e.idClaims(tok["id_token"].(string))["sid"] != nil {
		t.Fatalf("poll: %d %v", st, tok)
	}
	b.signOut("/logout")
	if r := bcl.received(); len(r) != 0 {
		t.Errorf("bank was told about a logout: %+v", r)
	}
}

// A key-based client authenticates at /bc-authorize with an assertion,
// whose aud may be the issuer or the endpoint's URL, and polls the same way.
func TestCIBAPrivateKeyJWT(t *testing.T) {
	t.Parallel()
	k := rsaKey("ciba-key")
	e := newEnvCfg(t, func(c *config.Config) { withCIBA(c); keyClient("keybank", k)(c) })
	form := url.Values{"scope": {"openid"}, "login_hint": {"alice"}}
	for _, aud := range []string{e.ts.URL, e.ts.URL + "/bc-authorize"} {
		st, out := e.tokenAt("/bc-authorize", withAssertion(form, e.assertion(k, "keybank", "aud", aud)), "", "")
		if st != 200 {
			t.Fatalf("aud %s: %d %v", aud, st, out)
		}
		id := out["auth_req_id"].(string)
		e.cibaApproveDirect(id)
		st, tok := e.tokenAt("/token", withAssertion(url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {id}}, e.assertion(k, "keybank")), "", "")
		if st != 200 || tok["id_token"] == nil {
			t.Fatalf("poll: %d %v", st, tok)
		}
	}
	// An assertion for another endpoint is refused.
	st, out := e.tokenAt("/bc-authorize", withAssertion(form, e.assertion(k, "keybank", "aud", e.ts.URL+"/par")), "", "")
	wantOAuthError(t, "assertion for /par", st, out, 401, "invalid_client")
}
