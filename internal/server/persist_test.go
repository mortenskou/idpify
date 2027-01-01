package server

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// persistEnv is an on-disk env with session persistence on. It returns the
// env and the path of its sessions file.
func persistEnv(t *testing.T, more func(*config.Config)) (*env, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) {
		c.InMemory, c.DataDir, c.Sessions.Persist = false, dir, true
		if more != nil {
			more(c)
		}
	})
	return e, filepath.Join(dir, "sessions.json")
}

func (e *env) mustRestart(change func(*config.Config)) {
	e.t.Helper()
	if err := e.restart(change); err != nil {
		e.t.Fatal(err)
	}
}

// crashRestart restarts as after a crash: the old server stops without
// saving anything at shutdown, so only what was saved as it happened counts.
func (e *env) crashRestart(change func(*config.Config)) {
	e.t.Helper()
	e.srv.closeOnce.Do(func() { close(e.srv.done) })
	e.mustRestart(change)
}

func TestSessionSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, nil)
	e.enableTOTP("alice")
	b := e.browser()
	_, body := b.follow(b.get("/authorize?" + with(webQuery, "acr_values", "mfa").Encode()))
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	before := e.idClaims(tok["id_token"].(string))

	e.mustRestart(nil)

	// Spec: sessions-and-logout / Signed-in browser after a restart
	res, _ = b.follow(b.get("/authorize?" + webQuery.Encode()))
	code := callbackParams(t, res).Get("code")
	if code == "" {
		t.Fatalf("no code after the restart: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	st, tok = e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token after the restart: %d %v", st, tok)
	}
	after := e.idClaims(tok["id_token"].(string))
	if !reflect.DeepEqual(after["amr"], []any{"pwd", "otp", "mfa"}) || after["auth_time"] != before["auth_time"] || after["sub"] != before["sub"] {
		t.Fatalf("claims after the restart: %v, before: %v", after, before)
	}
}

func TestRefreshTokenSurvivesRestart(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, func(c *config.Config) { withAPIs(c); withAPI(c) })
	_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token: %v", tok)
	}
	// A refresh token from an on-behalf-of exchange (openspec change
	// obo-refresh-tokens).
	st, obo := e.oboAt("/token", "api://api-b/read openid offline_access")
	oboRT, _ := obo["refresh_token"].(string)
	if st != 200 || oboRT == "" {
		t.Fatalf("on-behalf-of: %d %v", st, obo)
	}
	// An authorization code issued but not redeemed.
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(webQuery)

	e.mustRestart(nil)

	// Spec: sessions-and-logout / Refresh token after a restart
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}
	if st, out := e.token(refresh, "web", "web-secret"); st != 200 || out["access_token"] == nil {
		t.Fatalf("refresh after the restart: %d %v", st, out)
	}
	if st, out := e.token(refresh, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("rotated refresh token reused: %d %v", st, out)
	}
	// The exchange grant is still marked as one: its refresh gives no ID
	// token although its scope has openid.
	if g, ok := e.srv.refresh.get(oboRT); !ok || !g.Exchange {
		t.Fatalf("exchange grant after the restart: %+v %v", g, ok)
	}
	if st, out := e.exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {oboRT}}); st != 200 || out["access_token"] == nil || out["id_token"] != nil {
		t.Fatalf("exchange refresh after the restart: %d %v", st, out)
	}
	// Spec: sessions-and-logout / Code from before a restart
	st, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("code from before the restart: %d %v", st, out)
	}
}

// sessionCookieValue returns the browser's session cookie value.
func (b *browser) sessionCookieValue() string {
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == sessionCookie {
			return c.Value
		}
	}
	return ""
}

func TestExpiredSessionDropped(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, func(c *config.Config) { c.Tokens.SessionTTL.Duration = time.Second })
	b, _ := e.signIn("alice", "alice-pass")
	id := b.sessionCookieValue()
	if raw, _ := os.ReadFile(file); !strings.Contains(string(raw), id) {
		t.Fatal("the sessions file does not hold the new session")
	}
	// The session expires while the server is stopped.
	e.srv.Close()
	if raw, _ := os.ReadFile(file); !strings.Contains(string(raw), id) {
		t.Fatal("the sessions file lost the session at shutdown")
	}
	time.Sleep(1100 * time.Millisecond)

	e.mustRestart(nil)

	// Spec: sessions-and-logout / Expired session dropped
	if b.signedIn() {
		t.Fatal("expired session still signed in after the restart")
	}
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), id) {
		t.Fatal("the sessions file still holds the expired session")
	}
}

func TestSessionsFileMode(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, nil)
	e.signIn("alice", "alice-pass")
	// Spec: sessions-and-logout / File mode
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("sessions file mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestPersistenceOff(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, func(c *config.Config) { c.InMemory, c.DataDir = false, dir })
	b, _ := e.signIn("alice", "alice-pass")
	e.mustRestart(nil)
	// Spec: sessions-and-logout / Persistence off
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("sessions file without persistence: %v", err)
	}
	if b.signedIn() {
		t.Fatal("signed in after a restart without persistence")
	}
}

func TestSignInInProgressDoesNotSurvive(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, nil)
	b, flow := e.startLogin("/login")
	res, _ := b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass")
	wantRedirect(t, "bob password", res, "/login/mfa")

	e.mustRestart(nil)

	// Spec: sessions-and-logout / Sign-in in progress with persistence
	res, body := b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Start a new sign-in") || b.holdsSession() {
		t.Fatalf("old sign-in attempt after a restart: %d", res.StatusCode)
	}
}

// cookieSignedIn reports whether a session cookie with this value is
// accepted, as if a browser that kept it sent it.
func (e *env) cookieSignedIn(value string) bool {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/account", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: value})
	res, err := e.browser().c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode == 200
}

func TestLogoutStaysAfterRestart(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	id := b.sessionCookieValue()
	b.follow(b.signOut("/logout"))
	if e.cookieSignedIn(id) {
		t.Fatal("logout did not end the session")
	}

	e.crashRestart(nil)

	// Spec: sessions-and-logout / Logout before a restart
	if e.cookieSignedIn(id) {
		t.Fatal("a logged-out session is back after the restart")
	}
}

func TestRevokedStaysAfterRestart(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, nil)
	al, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	id, rt := al.sessionCookieValue(), tok["refresh_token"].(string)
	a, csrf := e.signIn("admin", "admin-pass")
	var handle string
	e.srv.sessions.each(func(k string, x *Session) {
		if k == id {
			handle = x.Handle
		}
	})
	res, _ := a.post("/admin/sessions/"+handle+"/revoke", url.Values{"csrf": {csrf}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("revoke session: %d", res.StatusCode)
	}
	if st, _, _ := e.call("POST", "/revoke", url.Values{"token": {rt}}, basic("web", "web-secret")); st != 200 {
		t.Fatalf("revoke refresh token: %d", st)
	}

	e.crashRestart(nil)

	// Spec: sessions-and-logout / Revoked before a restart
	if e.cookieSignedIn(id) {
		t.Fatal("a revoked session is back after the restart")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("revoked refresh token after the restart: %d %v", st, out)
	}
}

func TestUserDisabledWhileStopped(t *testing.T) {
	t.Parallel()
	e, _ := persistEnv(t, func(c *config.Config) { c.SeedMode = config.SeedOverwrite })
	b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rt := tok["refresh_token"].(string)

	e.crashRestart(func(c *config.Config) {
		for i := range c.Users {
			if c.Users[i].Username == "alice" {
				c.Users[i].Disabled = true
			}
		}
	})

	// Spec: sessions-and-logout / User disabled while stopped
	if !e.user("alice").Disabled {
		t.Fatal("alice is not disabled after the restart")
	}
	if b.signedIn() {
		t.Fatal("a disabled user is still signed in")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("disabled user's refresh token: %d %v", st, out)
	}
}

func TestDamagedSessionsFile(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, nil)
	e.srv.Close()
	if err := os.WriteFile(file, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Spec: sessions-and-logout / Damaged file
	err := e.restart(nil)
	if err == nil || !strings.Contains(err.Error(), file) {
		t.Fatalf("start with a damaged sessions file: %v", err)
	}
	if raw, _ := os.ReadFile(file); string(raw) != "{not json" {
		t.Fatalf("damaged sessions file was changed: %q", raw)
	}
}

func TestResetWithPersistence(t *testing.T) {
	t.Parallel()
	e, file := persistEnv(t, withAPI)
	b, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	rt, id := tok["refresh_token"].(string), b.sessionCookieValue()
	if st, body := e.testAPI("/test/reset", apiKey, ""); st != http.StatusNoContent {
		t.Fatalf("reset: %d %s", st, body)
	}
	// Seeded users get new IDs on reset, which alone would end the session,
	// so check the file itself too.
	if raw, _ := os.ReadFile(file); strings.Contains(string(raw), id) || strings.Contains(string(raw), rt) {
		t.Fatal("the sessions file still holds the session or refresh token after a reset")
	}

	e.crashRestart(nil)

	// Spec: operation / Reset with persistence
	if b.signedIn() {
		t.Fatal("signed in after a reset and a restart")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh token after a reset and a restart: %d %v", st, out)
	}
}
