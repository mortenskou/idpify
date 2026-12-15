package server

import (
	"net/http"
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
)

// Device Authorization Grant (openspec change device-authorization-grant).

// withDevice turns the device flow on and adds the public client cli.
func withDevice(c *config.Config) {
	c.DeviceFlow.Enabled = true
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "cli", Name: "Command line tool", Public: true})
}

// testClock is the clock the device flow reads in tests, so polling
// intervals and expiry can be stepped through without sleeping.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// clock makes the server read the device flow's time from a test clock.
// Call it before the first request.
func (e *env) clock() *testClock {
	c := &testClock{t: time.Now()}
	e.srv.setClock(c.now)
	return c
}

// deviceCode requests a device code for cli with scope and extra parameters.
func (e *env) deviceCode(scope string, kv ...string) map[string]any {
	e.t.Helper()
	form := url.Values{"client_id": {"cli"}, "scope": {scope}}
	for i := 0; i+1 < len(kv); i += 2 {
		form.Set(kv[i], kv[i+1])
	}
	st, out := e.tokenAt("/device_authorization", form, "", "")
	if st != 200 {
		e.t.Fatalf("device authorization: %d %v", st, out)
	}
	return out
}

// poll sends the device code grant for client cli.
func (e *env) poll(deviceCode string) (int, map[string]any) {
	e.t.Helper()
	return e.tokenAt("/token", url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {deviceCode}}, "", "")
}

// Spec: decoupled-flows / Flow off
func TestDeviceFlowOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if st, _ := e.tokenAt("/device_authorization", url.Values{"client_id": {"web"}, "scope": {"openid"}}, "web", "web-secret"); st != 404 {
		t.Errorf("device authorization endpoint: %d, want 404", st)
	}
	if res, _ := e.browser().get("/device"); res.StatusCode != 404 {
		t.Errorf("/device: %d, want 404", res.StatusCode)
	}
	st, out := e.tokenAt("/token", url.Values{"grant_type": {deviceGrantType}, "device_code": {"x"}}, "web", "web-secret")
	wantOAuthError(t, "device grant off", st, out, 400, "unsupported_grant_type")
	if d := e.discovery("/.well-known/openid-configuration"); d["device_authorization_endpoint"] != nil ||
		strings.Contains(mustJSON(d["grant_types_supported"]), "device_code") {
		t.Errorf("discovery mentions the device flow: %v %v", d["device_authorization_endpoint"], d["grant_types_supported"])
	}
}

var reUserCode = regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`)

// Spec: decoupled-flows / Device code issued
func TestDeviceCodeIssued(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid profile offline_access")
	uc, _ := out["user_code"].(string)
	if dc, _ := out["device_code"].(string); len(dc) < 32 {
		t.Errorf("device_code %q", dc)
	}
	if !reUserCode.MatchString(uc) {
		t.Errorf("user_code %q", uc)
	}
	if out["verification_uri"] != e.ts.URL+"/device" || out["verification_uri_complete"] != e.ts.URL+"/device?user_code="+uc {
		t.Errorf("verification URIs %v %v", out["verification_uri"], out["verification_uri_complete"])
	}
	if out["expires_in"] != float64(900) || out["interval"] != float64(5) {
		t.Errorf("expires_in %v, interval %v", out["expires_in"], out["interval"])
	}
	if msg, _ := out["message"].(string); !strings.Contains(msg, e.ts.URL+"/device") || !strings.Contains(msg, uc) {
		t.Errorf("message %q", msg)
	}
	// Each request gets its own codes.
	if again := e.deviceCode("openid"); again["device_code"] == out["device_code"] || again["user_code"] == uc {
		t.Error("a second request got the same codes")
	}
}

// Spec: decoupled-flows / Client authentication fails
func TestDeviceClientAuthenticationFails(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	for what, req := range map[string]struct {
		form       url.Values
		user, pass string
	}{
		"no secret":      {url.Values{"client_id": {"web"}, "scope": {"openid"}}, "", ""},
		"wrong secret":   {url.Values{"scope": {"openid"}}, "web", "nope"},
		"unknown client": {url.Values{"client_id": {"nobody"}, "scope": {"openid"}}, "", ""},
	} {
		st, out := e.tokenAt("/device_authorization", req.form, req.user, req.pass)
		wantOAuthError(t, what, st, out, 401, "invalid_client")
		if out["user_code"] != nil || out["device_code"] != nil {
			t.Errorf("%s: codes in the error: %v", what, out)
		}
	}
	n := 0
	e.srv.userCodes.each(func(string, string) { n++ })
	if n != 0 {
		t.Errorf("%d user codes stored after failed requests", n)
	}
}

// setDevice changes the device grant behind a device code directly.
func (e *env) setDevice(deviceCode string, fn func(g *deviceGrant)) {
	e.t.Helper()
	if !e.srv.devices.update(deviceCode, fn) {
		e.t.Fatalf("no device grant %q", deviceCode)
	}
}

// approveDirect marks a device code allowed by alice without the browser.
func (e *env) approveDirect(deviceCode string) {
	e.t.Helper()
	alice := e.user("alice")
	e.setDevice(deviceCode, func(g *deviceGrant) {
		g.Status, g.UserID, g.SID, g.AuthTime, g.AMR = deviceApproved, alice.ID, "sid-1", time.Now(), []string{"pwd"}
	})
}

// Spec: decoupled-flows / Polling too fast
func TestDevicePollingTooFast(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	clk := e.clock()
	dc := e.deviceCode("openid")["device_code"].(string)
	st, out := e.poll(dc)
	wantOAuthError(t, "first poll", st, out, 400, "authorization_pending")
	clk.add(time.Second)
	st, out = e.poll(dc)
	wantOAuthError(t, "poll after 1s", st, out, 400, "slow_down")
	clk.add(6 * time.Second)
	st, out = e.poll(dc)
	wantOAuthError(t, "poll 6s later, interval now 10s", st, out, 400, "slow_down")
	// Waiting the new interval (now 15 s) is pending again.
	clk.add(15 * time.Second)
	st, out = e.poll(dc)
	wantOAuthError(t, "poll after the new interval", st, out, 400, "authorization_pending")
}

// Spec: decoupled-flows / Expired
func TestDeviceExpired(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withDevice(c)
		c.DeviceFlow.Interval.Duration, c.DeviceFlow.CodeLifetime.Duration = time.Second, 2*time.Second
	})
	clk := e.clock()
	dc := e.deviceCode("openid")["device_code"].(string)
	clk.add(3 * time.Second)
	st, out := e.poll(dc)
	wantOAuthError(t, "poll after the lifetime", st, out, 400, "expired_token")
}

// Spec: decoupled-flows / Denied
func TestDeviceDenied(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	dc := e.deviceCode("openid")["device_code"].(string)
	e.setDevice(dc, func(g *deviceGrant) { g.Status = deviceDenied })
	st, out := e.poll(dc)
	wantOAuthError(t, "denied code", st, out, 400, "access_denied")
	if out["access_token"] != nil || out["id_token"] != nil {
		t.Errorf("tokens issued: %v", out)
	}
}

// Spec: decoupled-flows / Code used twice or by another client
func TestDeviceCodeUsedTwiceOrByAnotherClient(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	clk := e.clock()
	dc := e.deviceCode("openid")["device_code"].(string)
	e.approveDirect(dc)
	if st, out := e.poll(dc); st != 200 || out["id_token"] == nil {
		t.Fatalf("approved code: %d %v", st, out)
	}
	clk.add(10 * time.Second)
	st, out := e.poll(dc)
	wantOAuthError(t, "code used twice", st, out, 400, "invalid_grant")

	fresh := e.deviceCode("openid")["device_code"].(string)
	e.approveDirect(fresh)
	st, out = e.tokenAt("/token", url.Values{"grant_type": {deviceGrantType}, "device_code": {fresh}}, "web", "web-secret")
	wantOAuthError(t, "another client's code", st, out, 400, "invalid_grant")
	if out["access_token"] != nil {
		t.Errorf("tokens issued to another client: %v", out)
	}
}

var reReq = regexp.MustCompile(`name="req" value="([^"]+)"`)

// device submits a user code on /device and follows the IdP's redirects.
func (b *browser) device(userCode string) (*http.Response, string) {
	return b.follow(b.post("/device", url.Values{"user_code": {userCode}}))
}

// confirmDevice posts an answer on the confirmation page with csrf.
func (b *browser) confirmDevice(page, csrf, decision string) (*http.Response, string) {
	form := url.Values{"req": {match(b.e.t, reReq, page)}, "decision": {decision}}
	if csrf != "" {
		form.Set("csrf", csrf)
	}
	return b.post("/device/confirm", form)
}

// deviceGrantFor returns a copy of the device grant behind a device code.
func (e *env) deviceGrantFor(deviceCode string) deviceGrant {
	e.t.Helper()
	var out deviceGrant
	if !e.srv.devices.update(deviceCode, func(x *deviceGrant) { out = *x }) {
		e.t.Fatalf("no device grant %q", deviceCode)
	}
	return out
}

// toConfirmation enters userCode in a fresh browser and signs alice in. It
// returns the browser, the confirmation page and the session's CSRF token.
func (e *env) toConfirmation(userCode string) (*browser, string, string) {
	e.t.Helper()
	b := e.browser()
	_, body := b.device(userCode)
	res, body := b.follow(b.password(body, "alice", "alice-pass"))
	if res.StatusCode != 200 || !strings.Contains(body, `action="/device/confirm"`) {
		e.t.Fatalf("expected the confirmation page, got %d:\n%s", res.StatusCode, body)
	}
	return b, body, match(e.t, reCSRF, body)
}

// Spec: decoupled-flows / Code entered and sign-in
func TestDeviceCodeEnteredAndSignIn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid profile")
	uc := out["user_code"].(string)
	b := e.browser()
	// The complete URI fills in the code.
	res, body := b.get(out["verification_uri_complete"].(string))
	if res.StatusCode != 200 || !strings.Contains(body, `name="user_code"`) || !strings.Contains(body, `value="`+uc+`"`) {
		t.Fatalf("code form: %d\n%s", res.StatusCode, body)
	}
	res, body = b.device(strings.ToLower(strings.ReplaceAll(uc, "-", "")))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) || !strings.Contains(body, "Command line tool") {
		t.Fatalf("expected the sign-in page for the app, got %d:\n%s", res.StatusCode, body)
	}
	res, body = b.follow(b.password(body, "alice", "alice-pass"))
	if res.StatusCode != 200 || !strings.Contains(body, `action="/device/confirm"`) || !strings.Contains(body, "Command line tool") || !strings.Contains(body, uc) {
		t.Fatalf("expected the confirmation page for cli with %s, got %d:\n%s", uc, res.StatusCode, body)
	}
}

// Spec: decoupled-flows / Wrong or expired code
func TestDeviceWrongOrExpiredCode(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withDevice(c)
		c.DeviceFlow.Interval.Duration, c.DeviceFlow.CodeLifetime.Duration = time.Second, 2*time.Second
	})
	clk := e.clock()
	expired := e.deviceCode("openid")["user_code"].(string)
	clk.add(3 * time.Second)
	answered := e.deviceCode("openid")
	e.setDevice(answered["device_code"].(string), func(g *deviceGrant) { g.Status = deviceDenied })
	for what, code := range map[string]string{"never issued": "BBBB-BBBB", "expired": expired, "answered": answered["user_code"].(string)} {
		b := e.browser()
		res, body := b.post("/device", url.Values{"user_code": {code}})
		if res.StatusCode != 400 || !strings.Contains(body, `name="user_code"`) || !strings.Contains(body, "not valid or has expired") {
			t.Errorf("%s code: %d\n%s", what, res.StatusCode, body)
		}
		if res.Header.Get("Location") != "" || b.holdsFlow() {
			t.Errorf("%s code started a sign-in", what)
		}
	}
}

// holdsFlow reports whether the browser has a sign-in flow cookie.
func (b *browser) holdsFlow() bool {
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == flowCookie && c.Value != "" {
			return true
		}
	}
	return false
}

// Spec: decoupled-flows / Allow
func TestDeviceAllow(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	res, body := b.confirmDevice(page, csrf, "allow")
	if res.StatusCode != 200 || !strings.Contains(body, "return to your device") {
		t.Fatalf("allow: %d\n%s", res.StatusCode, body)
	}
	if g := e.deviceGrantFor(out["device_code"].(string)); g.Status != deviceApproved || g.UserID != e.user("alice").ID {
		t.Fatalf("grant after allow: %+v", g)
	}
	// The answer is taken: posting again does not change it.
	if res, _ := b.confirmDevice(page, csrf, "deny"); res.StatusCode != 400 {
		t.Errorf("second answer: %d", res.StatusCode)
	}
	if g := e.deviceGrantFor(out["device_code"].(string)); g.Status != deviceApproved {
		t.Fatalf("grant after a second answer: %+v", g)
	}
}

// Spec: decoupled-flows / Deny
func TestDeviceDeny(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	res, body := b.confirmDevice(page, csrf, "deny")
	if res.StatusCode != 200 || !strings.Contains(body, "sign-in was cancelled") {
		t.Fatalf("deny: %d\n%s", res.StatusCode, body)
	}
	if g := e.deviceGrantFor(out["device_code"].(string)); g.Status != deviceDenied {
		t.Fatalf("grant after deny: %+v", g)
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "poll after deny", st, tok, 400, "access_denied")
}

// Spec: decoupled-flows / Missing CSRF token
func TestDeviceMissingCSRF(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid")
	b, page, _ := e.toConfirmation(out["user_code"].(string))
	admin, adminCSRF := e.signIn("admin", "admin-pass")
	for what, try := range map[string]func() (*http.Response, string){
		"no token":                  func() (*http.Response, string) { return b.confirmDevice(page, "", "allow") },
		"another session's token":   func() (*http.Response, string) { return b.confirmDevice(page, adminCSRF, "allow") },
		"another session's browser": func() (*http.Response, string) { return admin.confirmDevice(page, adminCSRF, "allow") },
		"a browser without session": func() (*http.Response, string) { return e.browser().confirmDevice(page, adminCSRF, "allow") },
	} {
		if res, _ := try(); res.StatusCode != 403 {
			t.Errorf("%s: %d, want 403", what, res.StatusCode)
		}
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "poll after refused answers", st, tok, 400, "authorization_pending")
}

// Spec: decoupled-flows / Cancelled sign-in
func TestDeviceCancelledSignIn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	out := e.deviceCode("openid")
	b := e.browser()
	if _, body := b.device(out["user_code"].(string)); !strings.Contains(body, `name="password"`) {
		t.Fatalf("expected the sign-in page:\n%s", body)
	}
	res, body := b.follow(b.cancel())
	if res.StatusCode != 200 || !strings.Contains(body, "sign-in was cancelled") {
		t.Errorf("cancel: %d\n%s", res.StatusCode, body)
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "poll after cancel", st, tok, 400, "access_denied")
}

// Spec: decoupled-flows / Pending then tokens (device)
func TestDevicePendingThenTokens(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	clk := e.clock()
	out := e.deviceCode("openid profile offline_access")
	dc := out["device_code"].(string)
	st, tok := e.poll(dc)
	wantOAuthError(t, "poll before the answer", st, tok, 400, "authorization_pending")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	clk.add(5 * time.Second)
	st, tok = e.poll(dc)
	if st != 200 {
		t.Fatalf("poll after allow: %d %v", st, tok)
	}
	alice := e.user("alice")
	if c := e.idClaims(tok["id_token"].(string)); c["sub"] != alice.ID || c["aud"] != "cli" || c["preferred_username"] != "alice" || amrOf(c) != "pwd" {
		t.Errorf("ID token: %v", c)
	}
	if st, info := e.userinfo(tok["access_token"].(string)); st != 200 || info["sub"] != alice.ID {
		t.Errorf("userinfo: %d %v", st, info)
	}
	rt, _ := tok["refresh_token"].(string)
	if st, out := e.tokenAt("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"cli"}}, "", ""); st != 200 || out["access_token"] == nil {
		t.Errorf("refresh: %d %v", st, out)
	}
}

// withDeviceClient is withDevice with a change to the client cli.
func withDeviceClient(change func(*config.ClientSeed)) func(*config.Config) {
	return func(c *config.Config) {
		withDevice(c)
		change(&c.Clients[len(c.Clients)-1])
	}
}

// passwordSession signs alice in with her password only, and then enrolls
// TOTP for her, so the session has no second factor.
func (e *env) passwordSession() *browser {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	e.enableTOTP("alice")
	return b
}

// Spec: decoupled-flows / Second factor required
func TestDeviceSecondFactorRequired(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.MFA = "required" }))
	b := e.passwordSession()
	out := e.deviceCode("openid")
	res, body := b.device(out["user_code"].(string))
	if res.StatusCode != 200 || !strings.Contains(body, "authenticator app") || strings.Contains(body, `action="/device/confirm"`) {
		t.Fatalf("expected the second-factor step, got %d:\n%s", res.StatusCode, body)
	}
	res, body = b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	if res.StatusCode != 200 || !strings.Contains(body, `action="/device/confirm"`) {
		t.Fatalf("expected the confirmation page, got %d:\n%s", res.StatusCode, body)
	}
	if res, _ := b.confirmDevice(body, match(t, reCSRF, body), "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	st, tok := e.poll(out["device_code"].(string))
	if st != 200 {
		t.Fatalf("poll: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["acr"] != "mfa" || !strings.Contains(amrOf(c), "otp") {
		t.Errorf("amr %v, acr %v", c["amr"], c["acr"])
	}
}

// Spec: decoupled-flows / MFA requested by the device
func TestDeviceMFARequestedByDevice(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	b := e.passwordSession()
	// Without acr_values the password session is enough.
	plain := e.deviceCode("openid")
	if _, body := b.device(plain["user_code"].(string)); !strings.Contains(body, `action="/device/confirm"`) {
		t.Fatalf("expected the confirmation page without acr_values:\n%s", body)
	}
	out := e.deviceCode("openid", "acr_values", "mfa")
	res, body := b.device(out["user_code"].(string))
	if res.StatusCode != 200 || !strings.Contains(body, "authenticator app") || strings.Contains(body, `action="/device/confirm"`) {
		t.Fatalf("expected the second-factor step, got %d:\n%s", res.StatusCode, body)
	}
}

// Spec: decoupled-flows / Consent on the confirmation page
func TestDeviceConsentOnConfirmation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.Consent = true }))
	out := e.deviceCode("openid email")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if !strings.Contains(page, "Sign you in") || !strings.Contains(page, "Your email address") {
		t.Fatalf("the confirmation page does not list the scopes:\n%s", page)
	}
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	given, ok := e.user("alice").Consents["cli"]
	if !ok || !slices.Contains(given.Scopes, "openid") || !slices.Contains(given.Scopes, "email") {
		t.Fatalf("stored consent: %+v", e.user("alice").Consents)
	}
	// Once agreed, the page no longer lists the scopes.
	again := e.deviceCode("openid email")
	_, page = b.device(again["user_code"].(string))
	if !strings.Contains(page, `action="/device/confirm"`) || strings.Contains(page, "Your email address") {
		t.Errorf("confirmation page after consent:\n%s", page)
	}
}

// Spec: decoupled-flows / Client fault applies
func TestDeviceClientFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.Fault = "expired" }))
	out := e.deviceCode("openid")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	st, tok := e.poll(out["device_code"].(string))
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

// deviceDiskEnv is onDiskEnv with the device flow on, the test API on, and
// change applied to the client cli.
func deviceDiskEnv(t *testing.T, change func(*config.ClientSeed)) (*env, func() (unblock func())) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) {
		c.InMemory, c.DataDir = false, dir
		withAPI(c)
		withDeviceClient(change)(c)
	})
	tmp := filepath.Join(dir, "store.json.tmp")
	return e, func() func() {
		t.Helper()
		if err := os.Mkdir(tmp, 0o700); err != nil {
			t.Fatal(err)
		}
		return func() {
			t.Helper()
			if err := os.Remove(tmp); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDeviceConsentNotSaved(t *testing.T) {
	t.Parallel()
	e, block := deviceDiskEnv(t, func(c *config.ClientSeed) { c.Consent = true })
	out := e.deviceCode("openid email")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	unblock := block()
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 500 {
		t.Errorf("allow while the store cannot be written: %d, want 500", res.StatusCode)
	}
	if _, ok := e.user("alice").Consents["cli"]; ok {
		t.Error("consent stored although nothing could be saved")
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "poll after a failed save", st, tok, 400, "authorization_pending")
	// The answer can be given again once the store works.
	unblock()
	if res, body := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 || !strings.Contains(body, "return to your device") {
		t.Errorf("allow after recovery: %d", res.StatusCode)
	}
}

// Spec: decoupled-flows / Discovery lists the device flow
func TestDeviceDiscovery(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withDevice)
	for _, p := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"} {
		d := e.discovery(p)
		if d["device_authorization_endpoint"] != e.ts.URL+"/device_authorization" {
			t.Errorf("%s: device_authorization_endpoint %v", p, d["device_authorization_endpoint"])
		}
		if g := mustJSON(d["grant_types_supported"]); g != `["authorization_code","implicit","refresh_token","client_credentials","`+deviceGrantType+`"]` {
			t.Errorf("%s: grant types %s", p, g)
		}
	}
}

// Spec: decoupled-flows / Device flow through the tenant authority
func TestDeviceTenantAuthority(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withDevice(c) })
	clk := e.clock()
	base := "/" + tenant
	d := e.discovery(base + "/v2.0/.well-known/openid-configuration")
	if d["device_authorization_endpoint"] != e.ts.URL+base+"/oauth2/v2.0/devicecode" {
		t.Fatalf("tenant discovery: device_authorization_endpoint %v", d["device_authorization_endpoint"])
	}
	if root := e.discovery("/.well-known/openid-configuration"); root["device_authorization_endpoint"] != e.ts.URL+"/device_authorization" {
		t.Errorf("root discovery with a tenant: %v", root["device_authorization_endpoint"])
	}
	for _, seg := range []string{"common", "organizations"} {
		if st, out := e.tokenAt("/"+seg+"/oauth2/v2.0/devicecode", url.Values{"client_id": {"cli"}, "scope": {"openid"}}, "", ""); st != 200 || out["user_code"] == nil {
			t.Errorf("%s alias: %d %v", seg, st, out)
		}
	}
	// As MSAL Python sends them.
	st, out := e.tokenAt(base+"/oauth2/v2.0/devicecode", url.Values{"client_id": {"cli"}, "client_info": {"1"}, "scope": {"openid profile offline_access"}}, "", "")
	if st != 200 {
		t.Fatalf("device code at the tenant: %d %v", st, out)
	}
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	clk.add(5 * time.Second)
	st, tok := e.tokenAt(base+"/oauth2/v2.0/token", url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "client_info": {"1"},
		"device_code": {out["device_code"].(string)}}, "", "")
	if st != 200 {
		t.Fatalf("poll at the tenant: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if c["iss"] != e.ts.URL+base+"/v2.0" || c["tid"] != tenant || c["oid"] == nil {
		t.Errorf("ID token iss %v, tid %v, oid %v", c["iss"], c["tid"], c["oid"])
	}
}

// Spec: decoupled-flows / Unknown tenant
func TestDeviceUnknownTenant(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withDevice(c) })
	if st, _ := e.tokenAt("/consumers/oauth2/v2.0/devicecode", url.Values{"client_id": {"cli"}, "scope": {"openid"}}, "", ""); st != 404 {
		t.Errorf("unknown tenant: %d, want 404", st)
	}
	// Without the device flow the tenant alias does not exist either.
	off := newEnvCfg(t, withTenant)
	if st, _ := off.tokenAt("/"+tenant+"/oauth2/v2.0/devicecode", url.Values{"client_id": {"web"}, "scope": {"openid"}}, "web", "web-secret"); st != 404 {
		t.Errorf("tenant alias with the flow off: %d, want 404", st)
	}
	if d := off.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration"); d["device_authorization_endpoint"] != nil {
		t.Errorf("tenant discovery with the flow off: %v", d["device_authorization_endpoint"])
	}
}

// Spec: decoupled-flows / Reset with a device code
func TestDeviceReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); withDevice(c) })
	out := e.deviceCode("openid")
	b, page, csrf := e.toConfirmation(out["user_code"].(string))
	if res, _ := b.confirmDevice(page, csrf, "allow"); res.StatusCode != 200 {
		t.Fatalf("allow: %d", res.StatusCode)
	}
	waiting := e.deviceCode("openid")
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "approved code after reset", st, tok, 400, "invalid_grant")
	st, tok = e.poll(waiting["device_code"].(string))
	wantOAuthError(t, "waiting code after reset", st, tok, 400, "invalid_grant")
	if res, _ := e.browser().post("/device", url.Values{"user_code": {waiting["user_code"].(string)}}); res.StatusCode != 400 {
		t.Errorf("user code after reset: %d, want 400", res.StatusCode)
	}
}

// Spec: decoupled-flows / Reset that cannot be saved
func TestDeviceResetNotSaved(t *testing.T) {
	t.Parallel()
	e, block := deviceDiskEnv(t, func(*config.ClientSeed) {})
	out := e.deviceCode("openid")
	unblock := block()
	defer unblock()
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 500 {
		t.Fatalf("reset with an unwritable store: %d, want 500", st)
	}
	st, tok := e.poll(out["device_code"].(string))
	wantOAuthError(t, "code after a failed reset", st, tok, 400, "authorization_pending")
}
