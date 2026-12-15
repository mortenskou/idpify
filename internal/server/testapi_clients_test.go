package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// webIDTokenExpired asks /test/token for an ID token for client web and
// reports whether it is outside its lifetime.
func (e *env) webIDTokenExpired() bool {
	e.t.Helper()
	st, body := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice"}`)
	if st != 200 {
		e.t.Fatalf("/test/token: %d %s", st, body)
	}
	var tok map[string]any
	if err := json.Unmarshal([]byte(body), &tok); err != nil {
		e.t.Fatal(err)
	}
	_, c, err := e.srv.keys().set.Verify(tok["id_token"].(string))
	if err != nil {
		e.t.Fatalf("ID token: %v", err)
	}
	return jose.CheckTimes(c, time.Now(), time.Minute) != nil
}

// Spec: operation / Fault switched per test
// Spec: operation / Reset restores the client
func TestTestAPIClientFault(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if e.webIDTokenExpired() {
		t.Fatal("expired before the change")
	}
	if st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"fault": "expired"}`); st != 204 {
		t.Fatalf("patch: %d %s", st, body)
	}
	if !e.webIDTokenExpired() {
		t.Fatal("the fault did not apply")
	}
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	if e.webIDTokenExpired() {
		t.Fatal("the fault stayed after reset")
	}
}

// Spec: operation / Refused client changes
// Spec: operation / Without the key
func TestTestAPIClientRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	before, _ := e.srv.store.Client("web")
	for _, c := range []struct {
		path, key, body string
		want            int
		msg             string
	}{
		{"/test/clients/web", apiKey, `{"fault": "nonsense"}`, 400, "fault"},
		{"/test/clients/web", apiKey, `{"allowed_origins": ["http://app.test/path"]}`, 400, "Allowed origins"},
		{"/test/clients/web", apiKey, `{"client_secret": "x"}`, 400, "client_secret"},
		{"/test/clients/web", apiKey, `not json`, 400, ""},
		{"/test/clients/nosuch", apiKey, `{"consent": true}`, 404, ""},
		{"/test/clients/web", "", `{"fault": "expired"}`, 401, ""},
		// Several members: one refused saves none of them.
		{"/test/clients/web", apiKey, `{"consent": true, "fault": "nonsense"}`, 400, "fault"},
	} {
		st, body := e.testAPICall("PATCH", c.path, c.key, c.body)
		if st != c.want || !strings.Contains(body, c.msg) {
			t.Errorf("%s %s: %d %s", c.path, c.body, st, body)
		}
	}
	after, _ := e.srv.store.Client("web")
	if mustJSON(before) != mustJSON(after) {
		t.Fatalf("client changed:\n%s\n%s", mustJSON(before), mustJSON(after))
	}
}

// A change sets only the members given, with the configuration's names.
func TestTestAPIClientMembers(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	body := `{"consent": true, "required_scopes": ["email"], "allowed_origins": ["https://*.app.test"], "mfa": "required", "jwks_uri": "https://keys.app.test/jwks"}`
	if st, out := e.testAPICall("PATCH", "/test/clients/web", apiKey, body); st != 204 {
		t.Fatalf("patch: %d %s", st, out)
	}
	c, _ := e.srv.store.Client("web")
	if !c.Consent || mustJSON(c.RequiredScopes) != `["email"]` || mustJSON(c.AllowedOrigins) != `["https://*.app.test"]` ||
		c.MFA != "required" || c.JWKSURI != "https://keys.app.test/jwks" || c.Secret != "web-secret" || len(c.RedirectURIs) != 1 {
		t.Fatalf("client after the change: %s", mustJSON(c))
	}
}

// Spec: sign-in / Lockout switched on at runtime
func TestTestAPILockoutOn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if st, body := e.testAPICall("PUT", "/test/lockout", apiKey, `{"attempts": 2, "duration": "1m"}`); st != 204 {
		t.Fatalf("put: %d %s", st, body)
	}
	e.lockAlice(2)
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("not locked")
	}
	st, body := e.testAPICall("GET", "/test/lockout", apiKey, "")
	var got struct {
		Lockout *config.Lockout `json:"lockout"`
		Locked  []struct {
			Username    string `json:"username"`
			LockedUntil string `json:"locked_until"`
			Seconds     int    `json:"seconds"`
		} `json:"locked"`
	}
	if err := json.Unmarshal([]byte(body), &got); st != 200 || err != nil {
		t.Fatalf("get: %d %s %v", st, body, err)
	}
	if got.Lockout == nil || got.Lockout.Attempts != 2 || len(got.Locked) != 1 || got.Locked[0].Username != "alice" || got.Locked[0].Seconds != 60 || got.Locked[0].LockedUntil == "" {
		t.Fatalf("get: %s", body)
	}
}

// Spec: sign-in / Lockout switched off at runtime
func TestTestAPILockoutOff(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); withAPI(c) })
	e.lockAlice(2)
	if st, body := e.testAPICall("DELETE", "/test/lockout", apiKey, ""); st != 204 {
		t.Fatalf("delete: %d %s", st, body)
	}
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("still locked")
	}
	e.lockAlice(5)
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("locked with lockout off")
	}
	if st, body := e.testAPICall("GET", "/test/lockout", apiKey, ""); st != 200 || !strings.Contains(body, `"lockout":null`) || !strings.Contains(body, `"locked":[]`) {
		t.Fatalf("get: %d %s", st, body)
	}
}

// Spec: sign-in / Refused lockout settings
func TestTestAPILockoutRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); withAPI(c) })
	for _, c := range []struct{ body, msg string }{
		{`{"attempts": 0, "duration": "1m"}`, "lockout: attempts must be from 1 to"},
		{`{"attempts": 2, "duration": "1m", "extra": 1}`, "max_duration"},
		{`not json`, ""},
	} {
		if st, body := e.testAPICall("PUT", "/test/lockout", apiKey, c.body); st != 400 || !strings.Contains(body, c.msg) {
			t.Errorf("%s: %d %s", c.body, st, body)
		}
	}
	if st, _ := e.testAPICall("PUT", "/test/lockout", "", `{"attempts": 9, "duration": "1m"}`); st != 401 {
		t.Fatalf("without key: %d", st)
	}
	// Still the configured two attempts.
	e.lockAlice(2)
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("settings changed by a refused request")
	}
}

// Spec: sign-in / Reset restores the configured lockout
func TestTestAPILockoutReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); withAPI(c) })
	e.testAPICall("DELETE", "/test/lockout", apiKey, "")
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	e.lockAlice(2)
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("not locked after reset")
	}
}

// lockSeconds calls the test API's lock for alice and returns the status
// and the answer's seconds.
func (e *env) lockSeconds() (int, int) {
	e.t.Helper()
	st, body := e.testAPI("/test/users/alice/lock", apiKey, "")
	var got struct {
		Seconds     int    `json:"seconds"`
		LockedUntil string `json:"locked_until"`
	}
	json.Unmarshal([]byte(body), &got)
	if st == 200 && got.LockedUntil == "" {
		e.t.Fatalf("lock without locked_until: %s", body)
	}
	return st, got.Seconds
}

// Spec: sign-in / Test API locks an account
// Spec: sign-in / Repeated locks grow
// Spec: sign-in / Lock of a locked account
func TestTestAPILock(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withGrowingLockout(3, 10*time.Minute)(c); withAPI(c) })
	clk := e.clock()
	if st, sec := e.lockSeconds(); st != 200 || sec != 60 {
		t.Fatalf("lock: %d %d", st, sec)
	}
	if e.lockedSeconds() != 60 {
		t.Fatal("not locked for a minute")
	}
	clk.add(30 * time.Second)
	if st, sec := e.lockSeconds(); st != 200 || sec != 30 {
		t.Fatalf("lock while locked: %d %d", st, sec)
	}
	clk.add(31 * time.Second)
	if st, sec := e.lockSeconds(); st != 200 || sec != 120 {
		t.Fatalf("second lock: %d %d", st, sec)
	}
}

// Spec: sign-in / Lock refused
func TestTestAPILockRefused(t *testing.T) {
	t.Parallel()
	off := newEnvCfg(t, withAPI)
	if st, _ := off.lockSeconds(); st != 409 {
		t.Fatalf("lockout off: %d", st)
	}
	e := newEnvCfg(t, func(c *config.Config) { withLockout(2)(c); withAPI(c) })
	if st, _ := e.testAPI("/test/users/nosuch/lock", apiKey, ""); st != 404 {
		t.Fatalf("unknown user: %d", st)
	}
	if st, _ := e.testAPI("/test/users/alice/lock", "", ""); st != 401 {
		t.Fatalf("without key: %d", st)
	}
}
