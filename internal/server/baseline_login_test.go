package server

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/totp"
)

// Tests added while writing the baseline specs (openspec change
// baseline-specs), for scenarios that had no test. A "// Spec:" comment names
// the capability and scenario an assertion covers.

func TestLoginAttemptExpires(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, flow := e.startLogin("/login")

	// Spec: sign-in / Step on an expired attempt
	e.srv.flows.mu.Lock()
	left := time.Until(e.srv.flows.m[flow].exp)
	e.srv.flows.mu.Unlock()
	if left > 15*time.Minute || left < 15*time.Minute-10*time.Second {
		t.Fatalf("attempt lifetime %v, want 15 minutes", left)
	}
	f, _ := e.srv.flows.get(flow)
	e.srv.flows.put(flow, f, -time.Second) // as if the 15 minutes had passed
	res, body := b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}})
	wantStatus(t, "password on an expired attempt", res, body, 400, expiredMsg)
	if b.signedIn() {
		t.Fatal("signed in on an expired attempt")
	}
}

func TestPasswordUnknownUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const generic = "Incorrect username or password."

	// Spec: sign-in / Unknown username in any case
	b, flow := e.startLogin("/login")
	res, body := b.password(`name="flow" value="`+flow+`"`, "GHOST", "x")
	wantStatus(t, "unknown user in upper case", res, body, 401, generic)

	// Spec: sign-in / Hint for an unknown user
	b = e.browser()
	res, body = b.follow(b.get("/authorize?" + with(webQuery, "login_hint", "nobody").Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="username" value="nobody"`) {
		t.Fatalf("hint not prefilled: %d", res.StatusCode)
	}
	res, body = b.password(body, "nobody", "anything")
	wantStatus(t, "hinted unknown user", res, body, 401, generic)
	if b.holdsSession() {
		t.Fatal("a login hint signed someone in")
	}
}

func TestMFASessionIsNotAskedAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, flow := e.startLogin("/login")
	res, _ := b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass")
	wantRedirect(t, "bob password", res, "/login/mfa")
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	wantRedirect(t, "bob code", res, "/account")

	// Spec: sign-in / Session that already has MFA
	res, _ = b.follow(b.get("/authorize?" + with(webQuery, "acr_values", "mfa").Encode()))
	code := callbackParams(t, res).Get("code")
	if code == "" {
		t.Fatalf("no code without a further prompt: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); c["acr"] != "mfa" || amrOf(c) != "pwd,otp,mfa" {
		t.Fatalf("acr %v amr %v", c["acr"], c["amr"])
	}
}

func TestEnrollmentCodeCannotBeReplayed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, flow := e.startLogin("/authorize?" + spaQuery().Encode())
	_, body := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	code, _ := totp.Code(match(t, reSecret, body), time.Now())
	res, _ := b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {code}})
	if res.StatusCode != http.StatusSeeOther || !e.user("alice").TOTPEnabled {
		t.Fatalf("enrollment: %d", res.StatusCode)
	}

	// Spec: sign-in / Confirmation code cannot be replayed at the next sign-in
	b, flow = e.startLogin("/login")
	res, _ = b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	// Spec: sign-in / Direct sign-in
	wantRedirect(t, "alice password after enrolling", res, "/login/mfa")
	res, body = b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}})
	wantStatus(t, "enrollment code replayed", res, body, 401, "not valid")
	if b.holdsSession() {
		t.Fatal("signed in with a replayed enrollment code")
	}
}

func TestSessionEndsWhenUserIsDeleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	if err := e.srv.store.DeleteUser(e.user("alice").ID); err != nil {
		t.Fatal(err)
	}

	// Spec: sessions-and-logout / User deleted while signed in
	if b.signedIn() {
		t.Fatal("deleted user's session still works")
	}
	if b.holdsSession() {
		t.Fatal("session of a deleted user kept")
	}
}

func TestSessionLifetimeFromConfig(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { c.Tokens.SessionTTL.Duration = 90 * time.Second })
	e.signIn("alice", "alice-pass")

	// Spec: sessions-and-logout / Configured lifetime
	n := 0
	e.srv.sessions.mu.Lock()
	for _, it := range e.srv.sessions.m {
		n++
		for what, left := range map[string]time.Duration{"cache entry": time.Until(it.exp), "session": time.Until(it.v.Expires)} {
			if left > 90*time.Second || left < 80*time.Second {
				t.Errorf("%s lifetime %v, want 90s", what, left)
			}
		}
	}
	e.srv.sessions.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d sessions", n)
	}
}

func TestSessionsDoNotSurviveRestart(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	onDisk := func(c *config.Config) { c.InMemory, c.DataDir = false, dir }
	e1 := newEnvCfg(t, onDisk)
	b, _ := e1.signIn("alice", "alice-pass")
	u, _ := url.Parse(e1.ts.URL)
	var cookie *http.Cookie
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no session cookie")
	}
	account := func(e *env) int {
		t.Helper()
		req, _ := http.NewRequest("GET", e.ts.URL+"/account", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie.Value})
		res, err := e.browser().c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if st := account(e1); st != 200 {
		t.Fatalf("before restart: %d", st)
	}
	e1.ts.Close()

	// Spec: sessions-and-logout / Restart with a persistent store
	e2 := newEnvCfg(t, onDisk)
	if e2.user("alice").Email != "alice@x.test" {
		t.Fatal("user account lost on restart")
	}
	if st := account(e2); st != http.StatusSeeOther {
		t.Fatalf("session cookie from before the restart: %d", st)
	}
}

func TestAccountNeedsSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Spec: sessions-and-logout / No session cookie without sign-in
	res, _ := e.browser().get("/account")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("account without a session: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestPasskeyLoginChallengeIsSingleUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	al, csrf := e.signIn("alice", "alice-pass")
	key := al.registerKey(csrf, "alice-key")

	b, flow := e.startLogin("/login")
	_, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out := b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": e.newSoftKey("never-registered").get(opts)}, "")
	wantJSONError(t, "unknown credential", st, out, 401, "Unknown passkey")

	// Spec: sign-in / Challenge reused after a refused assertion
	st, out = b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": key.get(opts)}, "")
	wantJSONError(t, "valid assertion for a used challenge", st, out, 400, "expired")
	if b.holdsSession() {
		t.Fatal("signed in with a used challenge")
	}
}
