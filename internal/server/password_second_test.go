package server

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/totp"
)

// keyWithoutUV gives alice a passkey that does not verify the user (a
// security key without a PIN), registered during a password session.
func (e *env) keyWithoutUV() *softKey {
	e.t.Helper()
	b, csrf := e.signIn("alice", "alice-pass")
	k := b.registerKey(csrf, "alice-key")
	k.noUV = true
	return k
}

// passkeyStep signs in with k on a new attempt at path and returns the
// browser, the attempt and where the passkey step sent it.
func (e *env) passkeyStep(k *softKey, path string) (*browser, string, string) {
	e.t.Helper()
	b, flow := e.startLogin(path)
	_, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out := b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, "")
	if st != 200 {
		e.t.Fatalf("passkey step: %d %v", st, out)
	}
	to, _ := out["redirect"].(string)
	return b, flow, to
}

func TestPasswordAfterPasskeyWithoutUV(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := e.keyWithoutUV()
	mfaQuery := "/authorize?" + with(webQuery, "acr_values", "mfa").Encode()

	// The holder of the key tries to enrol an authenticator app of their own.
	b, flow, to := e.passkeyStep(k, mfaQuery)
	if to != "/login/mfa" {
		t.Fatalf("passkey step sent the attempt to %q", to)
	}
	res, _ := b.get("/login/enroll")
	wantRedirect(t, "enrollment page", res, "/login/mfa")
	secret := totp.NewSecret()
	code, _ := totp.Code(secret, time.Now())
	res, _ = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {code}})
	// Spec: sign-in / Passkey without user verification does not lead to enrollment
	wantRedirect(t, "enrollment post", res, "/login/mfa")
	if e.user("alice").TOTPEnabled || b.holdsSession() {
		t.Fatalf("TOTP enabled %v, session %v", e.user("alice").TOTPEnabled, b.holdsSession())
	}

	// The second step offers the password; a wrong one keeps the attempt.
	res, body := b.follow(b.get("/login/mfa"))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) || !strings.Contains(body, `action="/login"`) {
		t.Fatalf("second step without a password field: %d\n%s", res.StatusCode, body)
	}
	res, body = b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"wrong"}})
	// Spec: sign-in / Wrong password at the second step
	wantStatus(t, "wrong password at the second step", res, body, 401, "Verify it")
	if !strings.Contains(body, "Incorrect") || b.holdsSession() {
		t.Fatalf("wrong password: session %v\n%s", b.holdsSession(), body)
	}
	res, _ = b.follow(b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}))
	cb := callbackParams(t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	c := e.idClaims(tok["id_token"].(string))
	// Spec: sign-in / Password after a passkey without user verification
	if amrOf(c) != "hwk,pwd,mfa" || c["acr"] != "mfa" {
		t.Fatalf("amr %v acr %v", c["amr"], c["acr"])
	}
}

func TestPasskeyWithoutUVNoSecondFactorNeeded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := e.keyWithoutUV()
	b, _, to := e.passkeyStep(k, "/authorize?"+webQuery.Encode())
	res, _ := b.follow(b.get(to))
	cb := callbackParams(t, res)
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d %v (passkey step sent to %q)", st, tok, to)
	}
	// Spec: sign-in / Passkey sign-in with no second factor needed
	if c := e.idClaims(tok["id_token"].(string)); amrOf(c) != "hwk" {
		t.Fatalf("amr %v", c["amr"])
	}
}

func TestAccountStepUpAfterPasskeyWithoutUV(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := e.keyWithoutUV()
	b, _, to := e.passkeyStep(k, "/login?return=/account")
	if res, _ := b.follow(b.get(to)); !b.holdsSession() {
		t.Fatalf("passkey sign-in: %d, no session", res.StatusCode)
	}
	res, _ := b.get("/account/totp")
	for i := 0; i < 5 && res.StatusCode == 303; i++ {
		loc := res.Header.Get("Location")
		if strings.HasPrefix(loc, "/login/enroll") || loc == "/login/mfa" {
			break
		}
		res, _ = b.get(loc)
	}
	// Spec: sign-in / Account step-up after a passkey without user verification
	wantRedirect(t, "account step-up", res, "/login/mfa")
	_, body := b.follow(b.get("/login/mfa"))
	if !strings.Contains(body, `name="password"`) {
		t.Fatalf("step-up page without a password field\n%s", body)
	}
}
