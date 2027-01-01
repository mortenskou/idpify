package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
	"github.com/mortenskou/idpify/internal/webauthn"
)

const expiredMsg = "This sign-in attempt expired"

var reTestCode = regexp.MustCompile(`Test mode — current code: <code>(\d{6})</code>`)

// spaQuery is an authorization request to the public client, whose policy
// requires MFA.
func spaQuery() url.Values {
	_, ch := pkce()
	return url.Values{"client_id": {"spa"}, "redirect_uri": {"http://spa.test/cb"}, "response_type": {"code"},
		"scope": {"openid"}, "code_challenge": {ch}, "code_challenge_method": {"S256"}}
}

// spaClaims redeems a code issued to the public client and returns the ID
// token claims.
func (e *env) spaClaims(code string) map[string]any {
	e.t.Helper()
	v, _ := pkce()
	// Spec: oidc / Public client redeems without a secret
	// Spec: oidc / S256
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {"spa"},
		"code_verifier": {v}, "redirect_uri": {"http://spa.test/cb"}}, "", "")
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return e.idClaims(tok["id_token"].(string))
}

// startLogin opens path in a fresh browser and returns it with the flow ID
// of the login page it lands on.
func (e *env) startLogin(path string) (*browser, string) {
	e.t.Helper()
	b := e.browser()
	// Spec: sign-in / Sign-in page starts an attempt
	res, body := b.follow(b.get(path))
	if res.StatusCode != 200 {
		e.t.Fatalf("%s: %d", path, res.StatusCode)
	}
	return b, match(e.t, reFlow, body)
}

func (e *env) enableTOTP(username string) {
	e.t.Helper()
	if _, err := e.srv.store.UpdateUser(e.user(username).ID, func(u *store.User) error {
		u.TOTPSecret, u.TOTPEnabled = bobSeed, true
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func bobCode() string {
	c, _ := totp.Code(bobSeed, time.Now())
	return c
}

func wantJSONError(t *testing.T, what string, st int, out map[string]any, status int, want string) {
	t.Helper()
	msg, _ := out["error"].(string)
	if st != status || !strings.Contains(msg, want) {
		t.Fatalf("%s: got %d %v, want %d mentioning %q", what, st, out, status, want)
	}
}

// ---- stale and missing flows ----

func TestLoginWithoutFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()

	// No flow cookie at all.
	// Spec: sign-in / Step without any attempt
	for _, p := range []string{"/login/mfa", "/login/enroll"} {
		res, body := b.get(p)
		wantStatus(t, "GET "+p, res, body, 400, expiredMsg)
	}
	for _, p := range []string{"/login", "/login/totp", "/login/enroll/totp"} {
		res, body := b.post(p, url.Values{"flow": {"x"}, "username": {"alice"}, "password": {"alice-pass"}, "code": {"123456"}})
		wantStatus(t, "POST "+p, res, body, 400, expiredMsg)
	}
	// Spec: sign-in / Passkey step without a matching attempt
	for _, p := range []string{"/login/passkey/begin", "/login/passkey/finish", "/login/enroll/passkey/begin", "/login/enroll/passkey/finish"} {
		st, out := b.postJSON(p, map[string]any{"flow": "x"}, "")
		wantJSONError(t, "POST "+p, st, out, 400, "expired")
	}
	for _, p := range []string{"/login/passkey/finish", "/login/enroll/passkey/finish"} {
		// Spec: sign-in / Passkey finish with a body that is not a JSON object
		st, out := b.postJSON(p, "not an object", "")
		wantJSONError(t, "malformed POST "+p, st, out, 400, "bad request")
	}
	if b.signedIn() {
		t.Fatal("signed in without a flow")
	}

	// A flow exists, but the submitted ID doesn't match the cookie (CSRF).
	b, flow := e.startLogin("/login")
	res, body := b.post("/login", url.Values{"flow": {flow + "x"}, "username": {"alice"}, "password": {"alice-pass"}})
	// Spec: sign-in / Form step with a wrong or missing attempt identifier
	wantStatus(t, "wrong flow ID", res, body, 400, expiredMsg)
	res, body = b.post("/login", url.Values{"username": {"alice"}, "password": {"alice-pass"}})
	wantStatus(t, "missing flow ID", res, body, 400, expiredMsg)
	if b.signedIn() {
		t.Fatal("signed in with a mismatched flow")
	}

	// A flow with no user yet can't skip to the second step.
	b, _ = e.startLogin("/login")
	res, body = b.get("/login/mfa")
	// Spec: sign-in / Second-factor page before the first factor
	wantStatus(t, "MFA page before first factor", res, body, 400, expiredMsg)
	b, flow = e.startLogin("/login")
	res, body = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	wantStatus(t, "TOTP before first factor", res, body, 400, expiredMsg)
	b, _ = e.startLogin("/login")
	res, body = b.get("/login/enroll")
	// Spec: sign-in / Enrollment page before the first factor
	wantStatus(t, "enroll before first factor", res, body, 400, expiredMsg)
	b, flow = e.startLogin("/login")
	st, out := b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	// Spec: sign-in / Enrollment step before the first factor
	wantJSONError(t, "passkey enroll before first factor", st, out, 400, "expired")
	// A passkey assertion needs a challenge from begin.
	// Spec: sign-in / Finish without begin (passkey)
	st, out = b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": map[string]any{}}, "")
	wantJSONError(t, "finish without begin", st, out, 400, "expired")

	// After the password, a user without TOTP can't use the TOTP step, and
	// can't confirm an enrollment that was never shown.
	b, flow = e.startLogin("/authorize?" + spaQuery().Encode())
	res, _ = b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	// Spec: sign-in / Correct password with a second factor needed
	// Spec: sign-in / Application policy required, nothing enrolled
	wantRedirect(t, "password with MFA required", res, "/login/enroll")
	res, body = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {"123456"}})
	// Spec: sign-in / Confirmation before the page was shown
	wantStatus(t, "enroll confirm before the page", res, body, 400, expiredMsg)
	b, flow = e.startLogin("/authorize?" + spaQuery().Encode())
	b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	res, body = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	// Spec: sign-in / User without TOTP
	wantStatus(t, "TOTP for a user without TOTP", res, body, 400, expiredMsg)
	if b.signedIn() {
		t.Fatal("signed in without completing MFA")
	}
}

func TestLoginReturnAndResume(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Signed in: /login goes straight to a safe local return path.
	b, _ := e.signIn("alice", "alice-pass")
	for ret, want := range map[string]string{
		"/account/totp":      "/account/totp",
		"":                   "/account",
		"//evil.test/x":      "/account",
		"https://evil.test/": "/account",
		`/\evil.test`:        "/account",
		"account":            "/account",
	} {
		res, _ := b.get("/login?return=" + url.QueryEscape(ret))
		// Spec: sign-in / Already signed in
		// Spec: sign-in / Unsafe return path is replaced
		wantRedirect(t, "return="+ret, res, want)
	}

	// Not signed in: the return path is used after login, if it is safe.
	b2, flow := e.startLogin("/login?return=" + url.QueryEscape("/account/totp"))
	res, _ := b2.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	// Spec: sign-in / Safe return path after sign-in
	wantRedirect(t, "login with return", res, "/account/totp")
	b3, flow := e.startLogin("/login?return=" + url.QueryEscape("//evil.test/"))
	res, _ = b3.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	// Spec: sign-in / Unsafe return path is replaced
	wantRedirect(t, "login with unsafe return", res, "/account")

	// A flow that already passed the first factor resumes at the next step.
	b4, flow := e.startLogin("/login")
	res, _ = b4.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass")
	// Spec: sign-in / No session between the factors
	wantRedirect(t, "bob password", res, "/login/mfa")
	res, _ = b4.get("/login")
	// Spec: sign-in / Sign-in page reopened after the password
	wantRedirect(t, "reopen /login mid-flow", res, "/login/mfa")
	if b4.holdsSession() {
		t.Fatal("bob signed in before the second factor")
	}

	// The user disappears mid-flow: the flow is dropped and login restarts.
	bob := e.user("bob")
	if err := e.srv.store.DeleteUser(bob.ID); err != nil {
		t.Fatal(err)
	}
	res, body := b4.get("/login/mfa")
	// Spec: sign-in / User deleted between the factors
	wantStatus(t, "MFA page for deleted user", res, body, 400, expiredMsg)
	b5, flow := e.startLogin("/login")
	e.srv.flows.update(flow, func(f *Flow) { f.UserID, f.AMR = bob.ID, []string{"pwd"} })
	res, body = b5.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	wantStatus(t, "TOTP for deleted user", res, body, 400, expiredMsg)
	b7, flow := e.startLogin("/login")
	e.srv.flows.update(flow, func(f *Flow) { f.UserID, f.AMR = bob.ID, []string{"pwd"} })
	res, body = b7.get("/login/enroll")
	wantStatus(t, "enroll for deleted user", res, body, 400, expiredMsg)
	b6, flow := e.startLogin("/login")
	e.srv.flows.update(flow, func(f *Flow) { f.UserID, f.AMR = bob.ID, []string{"pwd"} })
	res, _ = b6.get("/login")
	// Spec: sign-in / Sign-in page restarts after the user is deleted
	wantRedirect(t, "/login for deleted user", res, "/login")
	if _, ok := e.srv.flows.get(flow); ok {
		t.Fatal("flow for a deleted user was kept")
	}
	res, body = b6.get("/login")
	if res.StatusCode != 200 || match(t, reFlow, body) == flow {
		t.Fatalf("no fresh login page after the flow was dropped: %d", res.StatusCode)
	}
}

func TestLoginRejections(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.user("alice")
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Disabled = true; return nil })
	e.srv.store.CreateUser(&store.User{Username: "nopass", Email: "n@x.test"})

	try := func(user, pw string) string {
		t.Helper()
		b, flow := e.startLogin("/login")
		res, body := b.password(`name="flow" value="`+flow+`"`, user, pw)
		if res.StatusCode != 401 {
			t.Fatalf("%s/%s: %d", user, pw, res.StatusCode)
		}
		if !strings.Contains(body, `name="username" value="`+user+`"`) {
			t.Fatalf("%s: username not kept on the form", user)
		}
		if b.signedIn() {
			t.Fatalf("%s/%s: signed in", user, pw)
		}
		return body
	}
	const generic = "Incorrect username or password."
	// The disabled notice is only shown to someone who knows the password.
	// Spec: sign-in / Disabled user with the correct password
	if body := try("alice", "alice-pass"); !strings.Contains(body, "This account is disabled.") {
		t.Fatal("no disabled notice")
	}
	// Spec: sign-in / Disabled user with a wrong password
	if body := try("alice", "wrong"); !strings.Contains(body, generic) || strings.Contains(body, "disabled") {
		t.Fatal("wrong password on a disabled account leaks its state")
	}
	// Spec: sign-in / Unknown user
	// Spec: sign-in / Wrong or empty password
	// Spec: sign-in / User without a password
	for _, c := range [][2]string{{"ghost", "x"}, {"nopass", ""}, {"nopass", "anything"}, {"bob", ""}} {
		if body := try(c[0], c[1]); !strings.Contains(body, generic) {
			t.Fatalf("%s: no generic error", c[0])
		}
	}
	// Usernames are matched case-insensitively.
	// Spec: sign-in / Username in a different case
	if !e.canLogIn("ADMIN", "admin-pass") {
		t.Fatal("case-insensitive username login failed")
	}
}

// ---- test mode ----

func TestTestModeCodes(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.TestMode.MagicOTP = "424242"
		c.TestMode.ShowTOTPCodes = true
	})

	// The MFA page shows the current code, and the magic code is accepted.
	b, flow := e.startLogin("/login")
	_, body := b.follow(b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass"))
	// Spec: sign-in / Code shown on the second-step page
	shown := match(t, reTestCode, body)
	if _, ok := totp.Validate(bobSeed, shown, time.Now(), 1, 0); !ok {
		t.Fatalf("code shown on the MFA page (%s) is not valid", shown)
	}
	res, _ := b.post("/login/totp", url.Values{"flow": {flow}, "code": {"424242"}})
	// Spec: sign-in / Fixed code at the second step
	wantRedirect(t, "magic OTP", res, "/account")
	// The magic code doesn't consume a time step: the real code still works.
	b, flow = e.startLogin("/login")
	b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass")
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bobCode()}})
	// Spec: sign-in / Real code still works afterwards
	wantRedirect(t, "real code after magic code", res, "/account")

	// Forced enrollment shows the code for the new secret and takes the magic code.
	b, flow = e.startLogin("/authorize?" + spaQuery().Encode())
	_, body = b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	secret := match(t, reSecret, body)
	// Spec: sign-in / Code shown during setup
	if _, ok := totp.Validate(secret, match(t, reTestCode, body), time.Now(), 1, 0); !ok {
		t.Fatal("code shown on the enrollment page is not valid for its secret")
	}
	res, _ = b.follow(b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {"424242"}}))
	// Spec: sign-in / Valid confirmation code
	if c := e.spaClaims(callbackParams(t, res).Get("code")); amrOf(c) != "pwd,otp,mfa" {
		t.Fatalf("amr after magic enrollment %v", c["amr"])
	}
	if u := e.user("alice"); !u.TOTPEnabled || u.TOTPSecret != secret {
		t.Fatalf("enrollment not saved: %+v", u)
	}

	// The account setup page shows it too.
	a, _ := e.signIn("admin", "admin-pass")
	_, body = a.get("/account/totp")
	// Spec: sign-in / Code shown during setup
	if _, ok := totp.Validate(match(t, reSecret, body), match(t, reTestCode, body), time.Now(), 1, 0); !ok {
		t.Fatal("code shown on the account setup page is not valid for its secret")
	}

	// Without test mode nothing is shown and 424242 is just a wrong code.
	e2 := newEnv(t)
	b, flow = e2.startLogin("/login")
	_, body = b.follow(b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass"))
	// Spec: sign-in / Nothing shown without test mode
	if strings.Contains(body, "Test mode") {
		t.Fatal("test code shown without test mode")
	}
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {"424242"}})
	// Spec: sign-in / Fixed code without test mode
	wantStatus(t, "magic OTP without test mode", res, "", 401, "")
}

// ---- MFA policy ----

func TestMFAPolicies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.enableTOTP("alice")
	e.srv.store.PutClient(&store.Client{ID: "nomfa", Secret: "s", RedirectURIs: []string{"http://nomfa.test/cb"}, MFA: store.MFANone}, true)
	nomfa := url.Values{"client_id": {"nomfa"}, "redirect_uri": {"http://nomfa.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	acr := func(clientID, secret, redirect, code string) string {
		t.Helper()
		st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}}, clientID, secret)
		if st != 200 {
			t.Fatalf("token: %d %v", st, tok)
		}
		c := e.idClaims(tok["id_token"].(string))
		return c["acr"].(string) + ":" + amrOf(c)
	}

	// Policy "none": a user with TOTP is not asked for it.
	b, flow := e.startLogin("/authorize?" + nomfa.Encode())
	res, _ := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	// Spec: sign-in / Policy none, factor enrolled
	// Spec: sign-in / Password only
	if got := acr("nomfa", "s", "http://nomfa.test/cb", callbackParams(t, res).Get("code")); got != "1fa:pwd" {
		t.Fatalf("policy none: %s", got)
	}
	// ...unless the request asks for it,
	b, flow = e.startLogin("/authorize?" + with(nomfa, "acr_values", "mfa").Encode())
	res, _ = b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	// Spec: sign-in / Request asks for MFA
	wantRedirect(t, "policy none + acr_values=mfa", res, "/login/mfa")
	// ...or the user is marked MFA-required.
	b, flow = e.startLogin("/authorize?" + nomfa.Encode())
	res, _ = b.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass")
	// Spec: sign-in / User marked MFA-required
	wantRedirect(t, "policy none + user requires MFA", res, "/login/mfa")

	// Policy "optional": asked because a factor is enrolled. Wrong codes
	// and replays are refused.
	b, flow = e.startLogin("/authorize?" + webQuery.Encode())
	res, body := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	// Spec: sign-in / Optional policy, factor enrolled
	// Spec: sign-in / User with TOTP only
	if res.StatusCode != 200 || !strings.Contains(body, "two-step verification turned on") || strings.Contains(body, "data-passkey-login") {
		t.Fatalf("optional MFA page: %d\n%s", res.StatusCode, body)
	}
	// Spec: sign-in / Wrong, short, long or non-numeric code
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "000000"} {
		res, body = b.post("/login/totp", url.Values{"flow": {flow}, "code": {bad}})
		wantStatus(t, "bad code "+bad, res, body, 401, "not valid")
	}
	code := bobCode()
	res, _ = b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}}))
	// Spec: sign-in / Current code after the password
	// Spec: sign-in / Correct code after wrong ones
	// Spec: sign-in / Password and one-time code
	if got := acr("web", "web-secret", "http://app.test/cb", callbackParams(t, res).Get("code")); got != "mfa:pwd,otp,mfa" {
		t.Fatalf("optional policy with TOTP: %s", got)
	}
	b, flow = e.startLogin("/login")
	b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	res, _ = b.post("/login/totp", url.Values{"flow": {flow}, "code": {code}})
	// Spec: sign-in / Code replayed in a new attempt
	wantStatus(t, "replayed code", res, "", 401, "")
	if b.signedIn() {
		t.Fatal("signed in with a replayed code")
	}

	// Policy "required" with a factor enrolled says so on the page.
	b, flow = e.startLogin("/authorize?" + spaQuery().Encode())
	_, body = b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	// Spec: sign-in / Application policy required, factor enrolled
	if !strings.Contains(body, "requires a second step") {
		t.Fatalf("required MFA page:\n%s", body)
	}
}

// ---- forced enrollment ----

func TestForcedEnrollment(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, flow := e.startLogin("/authorize?" + spaQuery().Encode())
	res, body := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	// Spec: sign-in / Enrollment page after the password
	if res.StatusCode != 200 || !strings.Contains(body, "Set up two-step verification") {
		t.Fatalf("expected enrollment page: %d", res.StatusCode)
	}
	secret := match(t, reSecret, body)
	// Reloading keeps the same secret.
	// Spec: sign-in / Reloading keeps the secret
	if _, body = b.get("/login/enroll"); match(t, reSecret, body) != secret {
		t.Fatal("enrollment secret changed on reload")
	}

	// A wrong code doesn't enroll.
	res, body = b.post("/login/enroll/totp", url.Values{"flow": {flow}, "code": {"000000"}})
	// Spec: sign-in / Wrong confirmation code
	wantStatus(t, "bad enrollment code", res, body, 401, "not valid")
	if match(t, reSecret, body) != secret || e.user("alice").TOTPEnabled {
		t.Fatal("bad code changed enrollment state")
	}

	// Passkey enrollment: flow check, single-use challenge, invalid credential.
	k := e.newSoftKey("alice-enroll-key")
	st, out := b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": "wrong"}, "")
	wantJSONError(t, "begin with wrong flow", st, out, 400, "expired")
	// Spec: sign-in / Finish without begin (enrollment)
	st, out = b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": map[string]any{}}, "")
	wantJSONError(t, "finish without begin", st, out, 400, "expired")
	st, opts := b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	// Spec: sign-in / Creation options name the relying party and the user
	if st != 200 || opts["rp"].(map[string]any)["id"] != e.srv.rp.ID || opts["user"].(map[string]any)["name"] != "alice" {
		t.Fatalf("creation options %d %v", st, opts)
	}
	st, out = b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": map[string]any{
		"response": map[string]any{"clientDataJSON": "!!", "attestationObject": "!!"}}}, "")
	// Spec: sign-in / Malformed registration
	wantJSONError(t, "malformed registration", st, out, 400, "malformed registration response")
	good := k.create(opts)
	st, out = b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": good}, "")
	// Spec: sign-in / Challenge reused after a refusal
	wantJSONError(t, "challenge reuse after a failed attempt", st, out, 400, "expired")
	// A registration made for another origin is refused.
	evil := e.newSoftKey("evil-origin-key")
	evil.origin = "https://evil.test"
	_, opts = b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	st, out = b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": evil.create(opts)}, "")
	// Spec: sign-in / Registration made for another origin
	if st != 400 || len(e.user("alice").Passkeys) != 0 {
		t.Fatalf("wrong-origin registration: %d %v", st, out)
	}
	if b.holdsSession() {
		t.Fatal("signed in before enrollment finished")
	}

	_, opts = b.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow}, "")
	cred := k.create(opts)
	delete(cred, "name") // exercise the default name
	st, out = b.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow, "credential": cred}, "")
	if st != 200 {
		t.Fatalf("passkey enrollment: %d %v", st, out)
	}
	res, _ = b.follow(b.get(out["redirect"].(string)))
	// Spec: sign-in / Password and passkey
	// Spec: sign-in / Passkey enrolled with user verification
	if c := e.spaClaims(callbackParams(t, res).Get("code")); amrOf(c) != "pwd,hwk,user,mfa" || c["acr"] != "mfa" {
		t.Fatalf("claims after passkey enrollment: amr %v acr %v", c["amr"], c["acr"])
	}
	alice := e.user("alice")
	// Spec: sign-in / Passkey enrolled with user verification
	// Spec: sign-in / Registration without a name
	if len(alice.Passkeys) != 1 || !strings.HasPrefix(alice.Passkeys[0].Name, "Passkey 20") || !alice.Passkeys[0].UserVerified ||
		alice.Passkeys[0].AAGUID != "00000000-0000-0000-0000-000000000000" || alice.TOTPEnabled {
		t.Fatalf("stored passkey %+v", alice.Passkeys)
	}

	// The same authenticator can't be registered to a second account.
	e.srv.store.CreateUser(&store.User{Username: "carol", PasswordHash: e.user("admin").PasswordHash})
	b2, flow2 := e.startLogin("/authorize?" + spaQuery().Encode())
	b2.password(`name="flow" value="`+flow2+`"`, "carol", "admin-pass")
	_, opts = b2.postJSON("/login/enroll/passkey/begin", map[string]string{"flow": flow2}, "")
	dup := *k // create() records the user handle; keep alice's in k
	st, out = b2.postJSON("/login/enroll/passkey/finish", map[string]any{"flow": flow2, "credential": dup.create(opts)}, "")
	// Spec: sign-in / Credential already registered to another account
	wantJSONError(t, "duplicate credential", st, out, 400, "already registered")
	if len(e.user("carol").Passkeys) != 0 {
		t.Fatal("duplicate credential stored")
	}

	// Alice's next login offers the passkey as the second step, and the
	// account page lists it for exclusion on re-registration.
	b3, flow3 := e.startLogin("/authorize?" + spaQuery().Encode())
	_, body = b3.follow(b3.password(`name="flow" value="`+flow3+`"`, "alice", "alice-pass"))
	// Spec: sign-in / User with a passkey only
	// Spec: sign-in / Passkey enrolled during sign-in is offered next time
	if !strings.Contains(body, "data-passkey-login") || strings.Contains(body, `name="password"`) {
		t.Fatalf("MFA page doesn't offer the passkey, or offers the used password:\n%s", body)
	}
	st, opts = b3.postJSON("/login/passkey/begin", map[string]string{"flow": flow3}, "")
	// Spec: sign-in / Passkey after the password
	allow, _ := opts["allowCredentials"].([]any)
	if st != 200 || len(allow) != 1 || allow[0].(map[string]any)["id"] != alice.Passkeys[0].ID {
		t.Fatalf("allowCredentials %d %v", st, opts)
	}
	st, out = b3.postJSON("/login/passkey/finish", map[string]any{"flow": flow3, "credential": k.get(opts)}, "")
	if st != 200 {
		t.Fatalf("passkey second factor: %d %v", st, out)
	}
	res, _ = b3.follow(b3.get(out["redirect"].(string)))
	// Spec: sign-in / Passkey after the password
	// Spec: sign-in / Passkey enrolled during sign-in is offered next time
	if c := e.spaClaims(callbackParams(t, res).Get("code")); amrOf(c) != "pwd,hwk,user,mfa" {
		t.Fatalf("amr with passkey as second factor %v", c["amr"])
	}
	// Spec: sign-in / Use is recorded
	if u := e.user("alice"); u.Passkeys[0].SignCount != k.count || u.Passkeys[0].LastUsed.IsZero() {
		t.Fatalf("passkey use not recorded: %+v", u.Passkeys[0])
	}
}

// ---- passkey assertions that must be refused ----

func TestPasskeyLoginRejections(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	al, alcsrf := e.signIn("alice", "alice-pass")
	aliceKey := al.registerKey(alcsrf, "alice-key")
	ad, adcsrf := e.signIn("admin", "admin-pass")
	adminKey := ad.registerKey(adcsrf, "admin-key")

	// attempt runs begin + finish in a new passwordless flow.
	attempt := func(k *softKey, mutate func(cred map[string]any)) (int, map[string]any, *browser, string) {
		t.Helper()
		b, flow := e.startLogin("/login")
		st, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
		// Spec: sign-in / Passwordless sign-in with user verification
		if st != 200 || len(opts["allowCredentials"].([]any)) != 0 {
			t.Fatalf("begin: %d %v", st, opts)
		}
		cred := k.get(opts)
		if mutate != nil {
			mutate(cred)
		}
		st, out := b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": cred}, "")
		return st, out, b, flow
	}
	resp := func(c map[string]any) map[string]any { return c["response"].(map[string]any) }
	refused := func(what, want string, k *softKey, mutate func(map[string]any)) {
		t.Helper()
		st, out, b, _ := attempt(k, mutate)
		wantJSONError(t, what, st, out, 401, want)
		if b.signedIn() {
			t.Fatalf("%s: signed in", what)
		}
	}

	// Sanity: the unmodified assertion works.
	st, out, b, flow := attempt(aliceKey, nil)
	// Spec: sign-in / Passwordless sign-in with user verification
	if st != 200 || out["redirect"] != "/account" || !b.signedIn() {
		t.Fatalf("passwordless login: %d %v", st, out)
	}
	// The flow is finished: it can't be used again.
	st, out = b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	// Spec: sign-in / Step on a completed attempt
	wantJSONError(t, "begin on a finished flow", st, out, 400, "expired")

	// Spec: sign-in / Unknown credential
	refused("unknown credential", "Unknown passkey", e.newSoftKey("never-registered"), nil)
	// Spec: sign-in / Undecodable fields
	refused("bad credential id", "invalid credential id", aliceKey, func(c map[string]any) { c["rawId"] = "!!!" })
	refused("bad clientDataJSON", "malformed assertion", aliceKey, func(c map[string]any) { resp(c)["clientDataJSON"] = "!!!" })
	refused("bad authenticatorData", "malformed assertion", aliceKey, func(c map[string]any) { resp(c)["authenticatorData"] = "!!!" })
	refused("bad signature encoding", "malformed assertion", aliceKey, func(c map[string]any) { resp(c)["signature"] = "!!!" })
	// Spec: sign-in / User handle of another user
	refused("user handle of another user", "user handle does not match", aliceKey, func(c map[string]any) {
		resp(c)["userHandle"] = webauthn.B64.EncodeToString([]byte(e.user("admin").ID))
	})
	refused("undecodable user handle", "user handle does not match", aliceKey, func(c map[string]any) { resp(c)["userHandle"] = "!!!" })
	// Signed by a different key under alice's credential ID.
	forged := e.newSoftKey("alice-key")
	forged.userHdl = aliceKey.userHdl
	// Spec: sign-in / Signed by a different key
	refused("wrong key", "", forged, nil)
	// Signed for another origin.
	phished := *aliceKey
	phished.origin = "https://evil.test"
	phished.count += 10
	// Spec: sign-in / Assertion made for another origin
	refused("wrong origin", "", &phished, nil)
	// rawId missing: the id field is used instead.
	aliceKey.count += 20
	// Spec: sign-in / Credential identifier only in the id field
	st, out, _, _ = attempt(aliceKey, func(c map[string]any) { delete(c, "rawId") })
	if st != 200 {
		t.Fatalf("assertion with only id: %d %v", st, out)
	}

	// In a flow that already identified a user, another user's passkey is refused.
	b, flow = e.startLogin("/authorize?" + with(webQuery, "acr_values", "mfa").Encode())
	res, _ := b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
	wantRedirect(t, "alice password", res, "/login/mfa")
	_, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out = b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": adminKey.get(opts)}, "")
	// Spec: sign-in / Another account's passkey
	wantJSONError(t, "another account's passkey as second factor", st, out, 401, "different account")
	if b.holdsSession() {
		t.Fatal("signed in with another account's passkey")
	}
	// The right one then completes the same flow.
	_, opts = b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	st, out = b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": aliceKey.get(opts)}, "")
	// Spec: sign-in / OIDC request resumes after sign-in
	// Spec: sign-in / New challenge after a refusal
	if st != 200 || !strings.HasPrefix(out["redirect"].(string), "/authorize/resume?req=") {
		t.Fatalf("second factor: %d %v", st, out)
	}

	// A disabled user's passkey no longer works.
	e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.Disabled = true; return nil })
	// Spec: sign-in / Passkey of a disabled user
	refused("disabled user", "disabled", aliceKey, nil)
}

// ---- cancel ----

func TestLoginCancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Nothing to cancel.
	res, _ := e.browser().cancel()
	// Spec: sign-in / Cancel with nothing to cancel
	wantRedirect(t, "cancel without flow", res, "/login")

	// A plain login: the flow is discarded.
	b, flow := e.startLogin("/login")
	res, _ = b.cancel()
	// Spec: sign-in / Cancel a direct sign-in
	wantRedirect(t, "cancel plain login", res, "/login")
	if _, ok := e.srv.flows.get(flow); ok {
		t.Fatal("cancelled flow still exists")
	}
	res, body := b.post("/login", url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}})
	wantStatus(t, "login on a cancelled flow", res, body, 400, expiredMsg)

	// An OIDC request: the client is told the user cancelled.
	b, _ = e.startLogin("/authorize?" + with(webQuery, "state", "s-1").Encode())
	var reqID string
	e.srv.pending.each(func(k string, p *Pending) { reqID = k })
	res, _ = b.cancel()
	cb := callbackParams(t, res)
	// Spec: sign-in / Cancel an OIDC sign-in
	if !strings.HasPrefix(res.Header.Get("Location"), "http://app.test/cb?") || cb.Get("error") != "access_denied" ||
		cb.Get("state") != "s-1" || cb.Get("iss") != e.ts.URL || cb.Get("code") != "" {
		t.Fatalf("cancel callback: %s", res.Header.Get("Location"))
	}
	// The request is gone, so it can't be resumed after a later login.
	if reqID == "" {
		t.Fatal("no pending request found")
	}
	res, body = b.get("/authorize/resume?req=" + url.QueryEscape(reqID))
	// Spec: sign-in / Cancelled request cannot be resumed
	wantStatus(t, "resume a cancelled request", res, body, 400, "Login request expired")

	// The pending request already expired: cancel just returns to /login.
	b, _ = e.startLogin("/authorize?" + webQuery.Encode())
	e.srv.pending.each(func(k string, p *Pending) { reqID = k })
	e.srv.pending.del(reqID)
	res, _ = b.cancel()
	// Spec: sign-in / Cancel after the application's request expired
	wantRedirect(t, "cancel with expired request", res, "/login")
}

// ---- sessions and cookies ----

func TestSessionLifecycle(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	alice := e.user("alice")
	// Spec: sign-in / Correct password with no second factor needed
	if alice.LastLogin.IsZero() {
		t.Fatal("last login not recorded")
	}

	// A second login in the same browser replaces the session.
	var first string
	e.srv.sessions.each(func(k string, s *Session) { first = k })
	// Spec: sessions-and-logout / Signing in again
	b.follow(b.get("/authorize?" + with(webQuery, "prompt", "login").Encode()))
	_, body := b.get("/login")
	b.follow(b.password(body, "alice", "alice-pass"))
	n := 0
	e.srv.sessions.each(func(k string, s *Session) {
		n++
		if k == first {
			t.Error("old session survived a re-login")
		}
	})
	if n != 1 {
		t.Fatalf("%d sessions after re-login", n)
	}
	// The old session's CSRF token no longer works.
	res, _ := b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	// Spec: sessions-and-logout / CSRF token of the replaced session
	wantStatus(t, "stale CSRF token", res, "", 403, "")

	// Disabling the user kills the session on its next use.
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Disabled = true; return nil })
	if b.signedIn() {
		t.Fatal("disabled user's session still works")
	}
	// Spec: sessions-and-logout / User disabled while signed in
	e.srv.sessions.each(func(k string, s *Session) { t.Errorf("session of a disabled user kept: %s", s.Handle) })

	// An expired session is ignored.
	a, _ := e.signIn("admin", "admin-pass")
	live := map[string]*Session{}
	e.srv.sessions.each(func(k string, s *Session) { live[k] = s })
	for k, s := range live {
		e.srv.sessions.put(k, s, -time.Second)
	}
	// Spec: sessions-and-logout / Expired session
	if a.signedIn() {
		t.Fatal("expired session still works")
	}
	// A cookie naming no session is ignored too.
	// Spec: sessions-and-logout / Cookie naming no session
	req, _ := http.NewRequest("GET", e.ts.URL+"/account", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "made-up"})
	res, err := e.browser().c.Do(req)
	if err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("made-up session cookie: %v %v", res, err)
	}
}

func TestSessionRecordsClient(t *testing.T) {
	t.Parallel()
	// signIn signs alice in with the given X-Forwarded-For header lines and
	// returns her session.
	signIn := func(t *testing.T, e *env, forwarded ...string) *Session {
		t.Helper()
		b, flow := e.startLogin("/login")
		req, _ := http.NewRequest("POST", e.ts.URL+"/login", strings.NewReader(url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "idpify-test/1.0")
		for _, f := range forwarded {
			req.Header.Add("X-Forwarded-For", f)
		}
		res, err := b.c.Do(req)
		if err != nil || res.StatusCode != http.StatusSeeOther {
			t.Fatalf("login: %v %v", res, err)
		}
		var sess *Session
		e.srv.sessions.each(func(k string, s *Session) {
			if s.UserAgent == "idpify-test/1.0" {
				sess = s
			}
		})
		if sess == nil {
			t.Fatal("no session")
		}
		e.srv.sessions.del(sess.ID)
		return sess
	}

	t.Run("proxy not trusted", func(t *testing.T) {
		e := newEnv(t)
		// Spec: sessions-and-logout / Forged header without a trusted proxy
		sess := signIn(t, e, "203.0.113.7")
		if sess.IP != "127.0.0.1" {
			t.Fatalf("recorded %q from a header no proxy is trusted for", sess.IP)
		}
		// Spec: sessions-and-logout / Direct connection
		if sess = signIn(t, e); sess.IP != "127.0.0.1" {
			t.Fatalf("peer address %q", sess.IP)
		}
		// Seen through the admin's session list.
		signInVisible(t, e, "203.0.113.7", false)
	})

	t.Run("proxy trusted", func(t *testing.T) {
		e := newEnvCfg(t, func(c *config.Config) { c.TrustProxy = true })
		// The first entry is what the client sent; the proxy added the last.
		sess := signIn(t, e, " 198.51.100.9 , 203.0.113.7 ")
		// Spec: sign-in / Correct password with no second factor needed
		// Spec: sessions-and-logout / Behind a proxy
		if sess.IP != "203.0.113.7" || sess.UserAgent != "idpify-test/1.0" || strings.Join(sess.AMR, ",") != "pwd" {
			t.Fatalf("session %+v", sess)
		}
		if sess = signIn(t, e, "198.51.100.9", "192.0.2.1, 203.0.113.8"); sess.IP != "203.0.113.8" {
			t.Fatalf("repeated header: recorded %q", sess.IP)
		}
		// Spec: sessions-and-logout / Trusted proxy sends no usable entry
		for what, f := range map[string][]string{"no header": nil, "empty last entry": {"203.0.113.7, "}, "blank header": {" "}} {
			if sess = signIn(t, e, f...); sess.IP != "127.0.0.1" {
				t.Errorf("%s: recorded %q, want the peer address", what, sess.IP)
			}
		}
		signInVisible(t, e, "203.0.113.7", true)
	})
}

// signInVisible signs alice in with an X-Forwarded-For header and checks
// whether that address shows up in the admin's session list.
func signInVisible(t *testing.T, e *env, addr string, want bool) {
	t.Helper()
	b, flow := e.startLogin("/login")
	req, _ := http.NewRequest("POST", e.ts.URL+"/login", strings.NewReader(url.Values{"flow": {flow}, "username": {"alice"}, "password": {"alice-pass"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", addr)
	if res, err := b.c.Do(req); err != nil || res.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %v %v", res, err)
	}
	a, _ := e.signIn("admin", "admin-pass")
	_, body := a.get("/admin/sessions")
	if got := strings.Contains(body, addr); got != want {
		t.Fatalf("address %s in the admin session list: %v, want %v", addr, got, want)
	}
	if !strings.Contains(body, "127.0.0.1") {
		t.Fatal("the admin's own peer address is not in the session list")
	}
}

func TestCookieAttributes(t *testing.T) {
	t.Parallel()
	cookies := func(e *env) map[string]*http.Cookie {
		t.Helper()
		b, flow := e.startLogin("/login")
		res, _ := b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass")
		out := map[string]*http.Cookie{}
		for _, c := range res.Cookies() {
			out[c.Name] = c
		}
		// Spec: sessions-and-logout / Session after sign-in
		if out[sessionCookie] == nil || out[flowCookie] == nil {
			t.Fatalf("cookies set at login: %v", res.Cookies())
		}
		return out
	}
	// Spec: sessions-and-logout / Issuer over http
	for _, c := range cookies(newEnv(t)) {
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Secure {
			t.Errorf("http issuer: cookie %s: %+v", c.Name, c)
		}
	}
	// With an https issuer the cookies are marked Secure.
	e := newEnvCfg(t, func(c *config.Config) { c.Issuer = "https://idp.test" })
	// Spec: sessions-and-logout / Issuer over https
	cs := cookies(e)
	for _, c := range cs {
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || !c.Secure {
			t.Errorf("https issuer: cookie %s: %+v", c.Name, c)
		}
	}
	// The session cookie is a session cookie; the finished flow's is deleted.
	// Spec: sessions-and-logout / Cookie lifetimes
	if cs[sessionCookie].MaxAge != 0 || cs[sessionCookie].Value == "" || cs[flowCookie].MaxAge >= 0 {
		t.Fatalf("cookie lifetimes: session %+v flow %+v", cs[sessionCookie], cs[flowCookie])
	}
}
