package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

const (
	lockedText = "This account is locked after too many failed sign-ins. Try again in 60 seconds."
	badLogin   = "Incorrect username or password."
)

// withLockout sets lockout with n attempts and a one-minute duration.
func withLockout(n int) func(*config.Config) {
	return func(c *config.Config) {
		c.Lockout = &config.Lockout{Attempts: n, Duration: config.Duration{Duration: time.Minute}}
	}
}

// postPassword posts one password step in a fresh attempt and returns the
// status, the page and whether a session was created.
func (e *env) postPassword(user, pw string) (int, string, bool) {
	e.t.Helper()
	b, flow := e.startLogin("/login")
	res, body := b.password(`name="flow" value="`+flow+`"`, user, pw)
	if res.StatusCode == http.StatusSeeOther {
		b.follow(res, body)
		return res.StatusCode, body, b.signedIn()
	}
	return res.StatusCode, body, false
}

// lockAlice posts n wrong passwords for alice.
func (e *env) lockAlice(n int) {
	e.t.Helper()
	for range n {
		e.postPassword("alice", "wrong")
	}
}

// Spec: sign-in / Account locked after too many wrong passwords
func TestLockoutSignIn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(3))
	e.clock()
	for i := range 3 {
		if st, body, _ := e.postPassword("alice", "wrong"); st != 401 || !strings.Contains(body, badLogin) {
			t.Fatalf("wrong password %d: %d", i+1, st)
		}
	}
	st, body, in := e.postPassword("alice", "alice-pass")
	if st != 401 || !strings.Contains(body, lockedText) || in {
		t.Fatalf("locked: %d signed in %v, page has lock text %v", st, in, strings.Contains(body, lockedText))
	}
	// Other users are not affected.
	if !e.canLogIn("admin", "admin-pass") {
		t.Fatal("another user locked out")
	}
}

// Spec: sign-in / Lockout off by default
func TestLockoutOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.lockAlice(20)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("locked without lockout")
	}
}

// Spec: sign-in / Unknown usernames are not counted
func TestLockoutUnknownUser(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(2))
	for range 3 {
		if st, body, _ := e.postPassword("ghost", "x"); st != 401 || !strings.Contains(body, badLogin) {
			t.Fatalf("unknown user: %d", st)
		}
	}
}

// Spec: sign-in / Lockout ends and a wrong password locks again
func TestLockoutEnds(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(3))
	clk := e.clock()
	e.lockAlice(3)
	clk.add(time.Minute)
	if st, body, _ := e.postPassword("alice", "wrong"); st != 401 || !strings.Contains(body, badLogin) {
		t.Fatalf("wrong password after the lockout: %d", st)
	}
	if _, body, in := e.postPassword("alice", "alice-pass"); in || !strings.Contains(body, lockedText) {
		t.Fatal("not locked again")
	}
	clk.add(time.Minute)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("correct password after the second lockout refused")
	}
}

// Spec: sign-in / Success resets the count
func TestLockoutSuccessResets(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(3))
	e.lockAlice(2)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("first correct password refused")
	}
	e.lockAlice(2)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("count not reset by the success")
	}
}

// Spec: sign-in / Password grant counts and refuses
func TestLockoutPasswordGrant(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); c.TestMode.PasswordGrant = true })
	grant := func(pw string) (int, map[string]any) {
		return e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {pw}, "scope": {"openid"}}, "web", "web-secret")
	}
	for range 2 {
		if st, out := grant("wrong"); st != 400 || out["error"] != "invalid_grant" || out["error_description"] != "incorrect username or password" {
			t.Fatalf("wrong password: %d %v", st, out)
		}
	}
	st, out := grant("alice-pass")
	if d, _ := out["error_description"].(string); st != 400 || out["error"] != "invalid_grant" || !strings.Contains(d, "locked") || out["access_token"] != nil {
		t.Fatalf("locked: %d %v", st, out)
	}
	// The browser is locked out too.
	if _, body, _ := e.postPassword("alice", "alice-pass"); !strings.Contains(body, lockedText) {
		t.Fatal("sign-in page not locked by grant failures")
	}
}

// Spec: sign-in / Firebase toolkit counts and refuses
func TestLockoutFirebaseToolkit(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", withLockout(2))
	for range 2 {
		if st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "wrong"), nil); st != 400 || toolkitError(out) != "INVALID_LOGIN_CREDENTIALS" {
			t.Fatalf("wrong password: %d %v", st, out)
		}
	}
	st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil)
	msg, _ := out["error"].(map[string]any)["message"].(string)
	if st != 400 || msg != "TOO_MANY_ATTEMPTS_TRY_LATER : We have blocked all requests from this device due to unusual activity. Try again later." || out["idToken"] != nil {
		t.Fatalf("locked: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Entra's lockout
func TestLockoutEntra(t *testing.T) {
	t.Parallel()
	e := exchangeEnv(t, func(c *config.Config) { withTenant(c); withLockout(2)(c); c.TestMode.PasswordGrant = true })
	e.lockAlice(2)
	if st, body, _ := e.postPassword("alice", "alice-pass"); st != 401 || !strings.Contains(body, "Your account is temporarily locked to prevent unauthorized use. Try again later, and if you still have trouble, contact your admin.") {
		t.Fatalf("page: %d", st)
	}
	st, out := e.tokenAt(tenantToken, url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	codes, _ := out["error_codes"].([]any)
	if d, _ := out["error_description"].(string); st != 400 || out["error"] != "invalid_grant" || len(codes) != 1 || codes[0] != float64(50053) || !strings.HasPrefix(d, "AADSTS50053: ") {
		t.Fatalf("tenant token: %d %v", st, out)
	}
	// The root token path keeps IdPify's answer.
	st, out = e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	if st != 400 || out["error_codes"] != nil {
		t.Fatalf("root token: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Okta hides the lockout
func TestLockoutOkta(t *testing.T) {
	t.Parallel()
	e := newOkta(t, oktaBlock, withLockout(2))
	e.lockAlice(2)
	st, body, in := e.postPassword("alice", "alice-pass")
	if st != 401 || in || !strings.Contains(body, badLogin) || strings.Contains(body, "locked") {
		t.Fatalf("page: %d", st)
	}
}

// Spec: emulation-profiles / Auth0's lockout
func TestLockoutAuth0(t *testing.T) {
	t.Parallel()
	e := newAuth0(t, auth0Block, func(c *config.Config) { withLockout(2)(c); c.TestMode.PasswordGrant = true })
	e.lockAlice(2)
	const blocked = "Your account has been blocked after multiple consecutive login attempts."
	if _, body, _ := e.postPassword("alice", "alice-pass"); !strings.Contains(body, blocked) {
		t.Fatal("page lacks Auth0's text")
	}
	st, out := e.tokenAt("/oauth/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	if st != 429 || out["error"] != "too_many_attempts" || out["error_description"] != blocked {
		t.Fatalf("token: %d %v", st, out)
	}
}

// Spec: sign-in / Admin unlocks an account
func TestLockoutAdminUnlock(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(2))
	e.lockAlice(2)
	a, csrf := e.signIn("admin", "admin-pass")
	alice := e.user("alice")
	if _, page := a.get("/admin/users/" + alice.ID); !strings.Contains(page, "Locked until") || !strings.Contains(page, "/unlock") {
		t.Fatal("user page does not show the lock")
	}
	res, _ := a.post("/admin/users/"+alice.ID+"/unlock", url.Values{"csrf": {csrf}})
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/admin/users/"+alice.ID) {
		t.Fatalf("unlock: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("still locked")
	}
	if _, page := a.get("/admin/users/" + alice.ID); strings.Contains(page, "Locked until") {
		t.Fatal("page still shows the lock")
	}
}

// Spec: sign-in / Unlock without CSRF token
func TestLockoutAdminUnlockCSRF(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(2))
	e.lockAlice(2)
	a, _ := e.signIn("admin", "admin-pass")
	if res, _ := a.post("/admin/users/"+e.user("alice").ID+"/unlock", url.Values{}); res.StatusCode != 403 {
		t.Fatalf("without CSRF: %d", res.StatusCode)
	}
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("unlocked without CSRF")
	}
}

// Spec: sign-in / Test API unlocks
// Spec: sign-in / Unlock of an unknown user
// Spec: sign-in / Reset unlocks
func TestLockoutTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); withAPI(c) })
	e.lockAlice(2)
	if st, body := e.testAPI("/test/users/alice/unlock", apiKey, ""); st != 204 {
		t.Fatalf("unlock: %d %s", st, body)
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("still locked after the test API")
	}
	if st, _ := e.testAPI("/test/users/nosuch/unlock", apiKey, ""); st != 404 {
		t.Fatalf("unknown user: %d", st)
	}
	if st, _ := e.testAPI("/test/users/alice/unlock", "", ""); st != 401 {
		t.Fatalf("without key: %d", st)
	}
	e.lockAlice(2)
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("still locked after reset")
	}
}

// withGrowingLockout sets lockout with n attempts, a one-minute duration
// and max_duration maxd.
func withGrowingLockout(n int, maxd time.Duration) func(*config.Config) {
	return func(c *config.Config) {
		c.Lockout = &config.Lockout{Attempts: n, Duration: config.Duration{Duration: time.Minute}, MaxDuration: config.Duration{Duration: maxd}}
	}
}

// lockedSeconds posts alice's correct password and returns the wait the
// locked page names, or 0 when it signs her in or the page names none.
func (e *env) lockedSeconds() int {
	e.t.Helper()
	_, body, in := e.postPassword("alice", "alice-pass")
	if in {
		return 0
	}
	var n int
	if i := strings.Index(body, "Try again in "); i >= 0 {
		fmt.Sscanf(body[i+len("Try again in "):], "%d", &n)
	}
	return n
}

// Spec: sign-in / Repeated lockouts grow
func TestLockoutGrows(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withGrowingLockout(2, 10*time.Minute))
	clk := e.clock()
	e.lockAlice(2)
	if got := e.lockedSeconds(); got != 60 {
		t.Fatalf("first lockout: %d s", got)
	}
	clk.add(time.Minute)
	e.lockAlice(1)
	if got := e.lockedSeconds(); got != 120 {
		t.Fatalf("second lockout: %d s", got)
	}
}

// Spec: sign-in / Growth is capped
func TestLockoutGrowthCapped(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withGrowingLockout(1, 3*time.Minute))
	clk := e.clock()
	for i, want := range []int{60, 120, 180} {
		e.lockAlice(1)
		got := e.lockedSeconds()
		if got != want {
			t.Fatalf("lockout %d: %d s, want %d", i+1, got, want)
		}
		clk.add(time.Duration(got) * time.Second)
	}
}

// Spec: sign-in / Success resets the growth
func TestLockoutGrowthReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withGrowingLockout(1, 10*time.Minute))
	clk := e.clock()
	e.lockAlice(1)
	clk.add(time.Minute)
	e.lockAlice(1)
	clk.add(2 * time.Minute)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("not signed in after the lockout")
	}
	e.lockAlice(1)
	if got := e.lockedSeconds(); got != 60 {
		t.Fatalf("lockout after a success: %d s", got)
	}
}

// Spec: sign-in / Account-page password change counts toward the lockout
func TestLockoutAccountPassword(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withLockout(3))
	e.clock()
	b, csrf := e.signIn("alice", "alice-pass")
	change := func(cur string) (int, string) {
		res, body := b.post("/account/password", url.Values{"csrf": {csrf}, "current": {cur}, "new": {"new-password"}, "confirm": {"new-password"}})
		return res.StatusCode, body
	}
	for i := range 3 {
		if st, body := change("wrong"); st != 400 || !strings.Contains(body, "Current password is incorrect.") {
			t.Fatalf("wrong current password %d: %d", i+1, st)
		}
	}
	st, body := change("alice-pass")
	// Spec: sign-in / Account-page password change refused while locked
	if st != 400 || !strings.Contains(body, lockedText) {
		t.Fatalf("change while locked: %d, lock text %v", st, strings.Contains(body, lockedText))
	}
	if !store.CheckPassword(e.user("alice").PasswordHash, "alice-pass") {
		t.Fatal("the password changed while the account was locked")
	}
	// The same lock refuses the sign-in page.
	if st, body, in := e.postPassword("alice", "alice-pass"); st != 401 || !strings.Contains(body, lockedText) || in {
		t.Fatalf("sign-in while locked: %d signed in %v", st, in)
	}
}
