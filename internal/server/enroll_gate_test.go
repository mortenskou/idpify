package server

import (
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/totp"
)

// Enrollment during sign-in is only for an attempt that nextURL sends there
// (openspec change security-hardening-2).

var reDataFlow = regexp.MustCompile(`data-flow="([^"]+)"`)

// enrollOptions are creation options to build a registration from when begin
// was refused and returned none.
func enrollOptions(st int, opts map[string]any) map[string]any {
	if st == 200 {
		return opts
	}
	return map[string]any{"challenge": "AAAAAAAAAAAAAAAAAAAAAA", "user": map[string]any{"id": "AAAA"}}
}

// wantEnrollRefused fails unless a passkey enrollment answer is 403 with a
// redirect to the second-factor page.
func wantEnrollRefused(t *testing.T, what string, st int, out map[string]any) {
	t.Helper()
	if st != 403 || out["redirect"] != "/login/mfa" || out["error"] == nil {
		t.Fatalf("%s: want 403 with redirect /login/mfa, got %d %v", what, st, out)
	}
}

// Spec: sign-in / User with an authenticator app enrols a passkey
func TestEnrollRefusedWithSecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.password(body, "bob", "bob-pass")
	wantRedirect(t, "password", res, "/login/mfa")
	_, body = b.get("/login/mfa")
	flow := match(t, reFlow, body)

	st, opts := b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	wantEnrollRefused(t, "begin", st, opts)
	k := e.newSoftKey("attacker-key-1")
	st, out := b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": k.create(enrollOptions(st, opts))}, "")
	wantEnrollRefused(t, "finish", st, out)

	// The page and the TOTP confirmation send the attempt back to its step.
	res, body = b.get("/login/enroll")
	wantRedirect(t, "enroll page", res, "/login/mfa")
	if reSecret.MatchString(body) {
		t.Fatal("enroll page showed a secret")
	}
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {code}})
	wantRedirect(t, "enroll totp", res, "/login/mfa")

	if u := e.user("bob"); len(u.Passkeys) != 0 || u.TOTPSecret != bobSeed {
		t.Fatalf("bob changed: %d passkeys, secret %q", len(u.Passkeys), u.TOTPSecret)
	}
	if b.holdsSession() {
		t.Fatal("refused enrollment signed bob in")
	}
	// The attempt itself is untouched: the second factor still finishes it.
	res, _ = b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}}))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Fatalf("no code after the second factor: %v", cb)
	}
}

// Spec: sign-in / Passkey-only user enrols an authenticator app
func TestEnrollRefusedPasskeyOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// alice registers a passkey on the account page (her first factor).
	a, csrf := e.signIn("alice", "alice-pass")
	k := e.newSoftKey("alice-key-1")
	_, opts := a.postJSON("/account/passkeys/begin", nil, csrf)
	if st, out := a.postJSON("/account/passkeys/finish", map[string]any{"credential": k.create(opts)}, csrf); st != 200 {
		t.Fatalf("register: %d %v", st, out)
	}

	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}, "acr_values": {"mfa"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.password(body, "alice", "alice-pass")
	wantRedirect(t, "password", res, "/login/mfa")
	_, body = b.get("/login/mfa")
	flow := match(t, reDataFlow, body) // passkey only: no form, the button holds the attempt

	res, body = b.get("/login/enroll")
	code := "000000"
	if m := reSecret.FindStringSubmatch(body); m != nil {
		code, _ = totp.Code(m[1], time.Now())
	}
	wantRedirect(t, "enroll page", res, "/login/mfa")
	res, _ = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {code}})
	wantRedirect(t, "enroll totp", res, "/login/mfa")
	if u := e.user("alice"); u.TOTPEnabled || u.TOTPSecret != "" || len(u.Passkeys) != 1 {
		t.Fatalf("alice changed: totp %v %q, %d passkeys", u.TOTPEnabled, u.TOTPSecret, len(u.Passkeys))
	}
	if b.holdsSession() {
		t.Fatal("refused enrollment signed alice in")
	}
}

// Spec: sign-in / No second factor needed
func TestEnrollRefusedNoFactorNeeded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	flow := match(t, reFlow, body)
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	callbackParams(t, res) // optional policy, nothing enrolled: no second step

	res, body = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {"000000"}})
	if res.StatusCode != 400 || !regexp.MustCompile(`expired`).MatchString(body) {
		t.Fatalf("enroll totp: %d", res.StatusCode)
	}
	st, out := b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	if st != 400 || out["error"] == nil {
		t.Fatalf("enroll begin: %d %v", st, out)
	}
	if u := e.user("alice"); u.TOTPEnabled || len(u.Passkeys) != 0 {
		t.Fatalf("alice changed: %+v", u)
	}
}

// Spec: sign-in / Forced enrollment still works
func TestEnrollForcedStillWorks(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { c.Clients[0].MFA = "required" })
	b := e.browser()
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.password(body, "alice", "alice-pass")
	wantRedirect(t, "password", res, "/login/enroll")
	_, body = b.get("/login/enroll")
	code, _ := totp.Code(match(t, reSecret, body), time.Now())
	res, _ = b.follow(b.post("/login/enroll/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {code}}))
	cb := callbackParams(t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	if c := e.idClaims(tok["id_token"].(string)); amrOf(c) != "pwd,otp,mfa" {
		t.Fatalf("amr %v", c["amr"])
	}
	if !e.user("alice").TOTPEnabled {
		t.Fatal("TOTP not enabled")
	}
}
