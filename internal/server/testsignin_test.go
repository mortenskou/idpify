package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Browser sign-in through the test API (openspec change test-api-sign-in).

// signInLink asks the test API for a sign-in link for user with body (a
// JSON object, "" for none) and returns the link's path and query; it fails
// the test unless the answer is 200 with expires_in 60.
func (e *env) signInLink(user, body string) string {
	e.t.Helper()
	st, out := e.testAPICall("POST", "/test/users/"+user+"/sign-in", apiKey, body)
	var ans struct {
		URL       string `json:"url"`
		ExpiresIn int    `json:"expires_in"`
	}
	if st != 200 || json.Unmarshal([]byte(out), &ans) != nil || ans.ExpiresIn != 60 || !strings.HasPrefix(ans.URL, e.ts.URL+"/test/sign-in/") {
		e.t.Fatalf("sign-in link for %s: %d %s", user, st, out)
	}
	return strings.TrimPrefix(ans.URL, e.ts.URL)
}

// openLink opens a sign-in link in b and returns the answer, without
// following its redirect.
func (b *browser) openLink(link string) (*http.Response, string) {
	b.e.t.Helper()
	return b.get(link)
}

// Spec: operation / Sign-in link
func TestTestSignInLink(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b := e.browser()
	res, _ := b.openLink(e.signInLink("alice", ""))
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/account" {
		t.Fatalf("link: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	if got := res.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy %q", got)
	}
	res, body := b.get("/account")
	if res.StatusCode != 200 || !strings.Contains(body, "alice") {
		t.Fatalf("account page: %d", res.StatusCode)
	}
	if n := len(e.sessionsOf("alice")); n != 1 {
		t.Errorf("alice has %d sessions, want 1", n)
	}
}

// Spec: operation / Link returns to the app's authorization request
func TestTestSignInReturnTo(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	ret := "/authorize?" + with(webQuery, "state", "s1", "nonce", "n1").Encode()
	body, _ := json.Marshal(map[string]any{"return_to": ret})
	b := e.browser()
	res, _ := b.openLink(e.signInLink("alice", string(body)))
	if res.Header.Get("Location") != ret {
		t.Fatalf("link redirects to %q, want %q", res.Header.Get("Location"), ret)
	}
	res, _ = b.follow(res, "")
	cb := callbackParams(t, res)
	if cb.Get("code") == "" || cb.Get("state") != "s1" {
		t.Fatalf("callback %v", cb)
	}
	st, tok := e.token(webCodeForm(cb.Get("code")), "web", "web-secret")
	if st != 200 {
		t.Fatalf("redeem: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if c["sub"] != e.user("alice").ID || mustJSON(c["amr"]) != `["pwd"]` || c["sid"] == nil || c["nonce"] != "n1" {
		t.Errorf("ID token claims %v", c)
	}
}

// Spec: operation / MFA link
func TestTestSignInMFA(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].MFA = "required"
			}
		}
	})
	b := e.browser()
	b.openLink(e.signInLink("alice", `{"amr": ["pwd", "otp"]}`))
	res, _ := b.follow(b.get("/authorize?" + webQuery.Encode()))
	cb := callbackParams(t, res)
	st, tok := e.token(webCodeForm(cb.Get("code")), "web", "web-secret")
	if st != 200 {
		t.Fatalf("redeem: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	if mustJSON(c["amr"]) != `["pwd","otp","mfa"]` || c["acr"] != "mfa" {
		t.Errorf("amr %v, acr %v", c["amr"], c["acr"])
	}
}

// Spec: operation / Refused link requests
func TestTestSignInRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.testUserPatch("bob", `{"disabled": true}`)
	for _, c := range []struct {
		name, user, key, body string
		want                  int
	}{
		{"unknown user", "nobody", apiKey, "", 404},
		{"disabled user", "bob", apiKey, "", 400},
		{"unknown amr", "alice", apiKey, `{"amr": ["sms"]}`, 400},
		{"absolute return_to", "alice", apiKey, `{"return_to": "https://evil.test/"}`, 400},
		{"scheme-relative return_to", "alice", apiKey, `{"return_to": "//evil.test/"}`, 400},
		{"not JSON", "alice", apiKey, `amr=pwd`, 400},
		{"unknown member", "alice", apiKey, `{"password": "x"}`, 400},
		{"without the key", "alice", "", "", 401},
	} {
		st, out := e.testAPICall("POST", "/test/users/"+c.user+"/sign-in", c.key, c.body)
		if st != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, st, out, c.want)
		}
		if strings.Contains(out, "/test/sign-in/") {
			t.Errorf("%s: answer holds a link: %s", c.name, out)
		}
	}
	n := 0
	e.srv.signInLinks.each(func(string, *signInLink) { n++ })
	if n != 0 {
		t.Errorf("%d links made", n)
	}
}

// wantLinkRefused checks that b opening link gets the 400 page and no
// session cookie.
func wantLinkRefused(t *testing.T, b *browser, link string) {
	t.Helper()
	res, body := b.openLink(link)
	if res.StatusCode != 400 || !strings.Contains(body, "Ask the test API for a new") {
		t.Fatalf("link: %d %q", res.StatusCode, body)
	}
	if strings.Contains(res.Header.Get("Set-Cookie"), sessionCookie+"=") || b.holdsSession() {
		t.Fatal("a refused link set a session")
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers %v", res.Header)
	}
}

// Spec: operation / Link used twice
func TestTestSignInOnce(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	link := e.signInLink("alice", "")
	if res, _ := e.browser().openLink(link); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("first use: %d", res.StatusCode)
	}
	wantLinkRefused(t, e.browser(), link)
	wantLinkRefused(t, e.browser(), "/test/sign-in/"+strings.Repeat("A", 43))
}

// Spec: operation / Expired link
func TestTestSignInExpired(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	link := e.signInLink("alice", "")
	e.advance("61s")
	wantLinkRefused(t, e.browser(), link)
}

// Spec: operation / User disabled before the link is used
func TestTestSignInDisabledMeanwhile(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	link := e.signInLink("alice", "")
	e.testUserPatch("alice", `{"disabled": true}`)
	wantLinkRefused(t, e.browser(), link)
	link = e.signInLink("bob", "")
	e.testUserDelete("bob")
	wantLinkRefused(t, e.browser(), link)
}

// Spec: operation / Reset forgets links
func TestTestSignInReset(t *testing.T) {
	t.Parallel()
	// A fixed ID, so alice is the same user after the reset and only the
	// reset itself can make the link fail.
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		for i := range c.Users {
			if c.Users[i].Username == "alice" {
				c.Users[i].ID = "alice-fixed"
			}
		}
	})
	link := e.signInLink("alice", "")
	if st, out := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, out)
	}
	wantLinkRefused(t, e.browser(), link)
}

// Spec: operation / Link path without the test API
func TestTestSignInWithoutAPI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if res, _ := e.browser().get("/test/sign-in/anything"); res.StatusCode != 404 {
		t.Fatalf("link path: %d", res.StatusCode)
	}
}

// Spec: operation / Sign-out ends a link's session
func TestTestSignInLogout(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAPI)
	b := e.browser()
	b.openLink(e.signInLink("alice", ""))
	b.code(webQuery)
	handle := ""
	e.srv.sessions.each(func(_ string, x *Session) { handle = x.Handle })
	if res, _ := b.signOut("/logout"); res.StatusCode != 200 {
		t.Fatalf("logout: %d", res.StatusCode)
	}
	if c := e.idClaims(web.token(t)); c["sid"] != handle || handle == "" {
		t.Errorf("logout token sid %v, want %q", c["sid"], handle)
	}
	if b.signedIn() {
		t.Error("still signed in")
	}
}

// Spec: operation / Revocation ends a link's session
func TestTestSignInRevoked(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b := e.browser()
	b.openLink(e.signInLink("alice", ""))
	if out := e.revokeSessions("alice"); out["sessions"] != float64(1) {
		t.Fatalf("revoked %v", out)
	}
	if b.signedIn() {
		t.Error("still signed in")
	}
}
