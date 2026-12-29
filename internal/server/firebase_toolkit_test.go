package server

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
	"github.com/mortenskou/idpify/internal/totp"
)

// The Firebase Identity Toolkit and Secure Token paths (openspec change
// firebase-identity-toolkit). The project is demo-idpify, the toolkit
// client web; alice has ID alice, email alice@example.com and name Alice
// Liddell, as in the spec.

const (
	toolkitSignIn   = "/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword"
	toolkitLookup   = "/identitytoolkit.googleapis.com/v1/accounts:lookup"
	toolkitFinalize = "/identitytoolkit.googleapis.com/v2/accounts/mfaSignIn:finalize"
	secureToken     = "/securetoken.googleapis.com/v1/token"
)

// newToolkit is newFirebase with toolkit client web and more Firebase
// settings (members of emulate.firebase after toolkit_client, each
// preceded by a comma).
func newToolkit(t *testing.T, settings string, mutate func(*config.Config)) *env {
	t.Helper()
	return newFirebase(t, firebaseWith(`"toolkit_client": "web"`+settings), mutate)
}

// toolkit posts body (JSON, or a form when it starts with no brace) to
// path and returns the status, headers and decoded JSON object.
func (e *env) toolkit(path, body string, prep func(*http.Request)) (int, http.Header, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	if strings.HasPrefix(body, "{") {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if prep != nil {
		prep(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, res.Header, out
}

// signInBody is a signInWithPassword request body.
func signInBody(email, password string) string {
	b, _ := json.Marshal(map[string]any{"email": email, "password": password, "returnSecureToken": true})
	return string(b)
}

// toolkitError is the server code of a toolkit answer's error.message,
// read as the JS SDK reads it: the part before " : " ("" for none).
func toolkitError(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	m, _ := e["message"].(string)
	code, _, _ := strings.Cut(m, " : ")
	return code
}

func TestFirebaseToolkitSignIn(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)

	// Spec: emulation-profiles / Sign-in
	st, _, out := e.toolkit(toolkitSignIn+"?key=k", signInBody("Alice@Example.com", "alice-pass"), nil)
	if st != 200 || out["localId"] != "alice" || out["email"] != "alice@example.com" || out["displayName"] != "Alice Liddell" ||
		out["registered"] != true || out["refreshToken"] == nil || out["expiresIn"] != "3600" {
		t.Fatalf("sign-in: %d %v", st, out)
	}
	id, _ := out["idToken"].(string)
	c := e.idClaims(id)
	fb, _ := c["firebase"].(map[string]any)
	if c["aud"] != "demo-idpify" || c["iss"] != firebaseIss || fb["sign_in_provider"] != "password" || amrOf(c) != "pwd" {
		t.Errorf("sign-in ID token: %v", c)
	}
	certs, _ := e.googleCerts(firebaseCertMap)
	if k := certs[jwtHeader(t, id)["kid"].(string)]; k == nil || !verifyJWS(id, "RS256", k.PublicKey) {
		t.Errorf("the sign-in ID token does not verify with the certificate map")
	}

	// Spec: emulation-profiles / Wrong credentials
	if _, err := e.srv.store.CreateUser(&store.User{Username: "carol", Email: "carol@example.com"}); err != nil {
		t.Fatal(err)
	}
	for what, body := range map[string]string{
		"wrong password":        signInBody("alice@example.com", "wrong"),
		"unknown email":         signInBody("nobody@example.com", "alice-pass"),
		"user with no password": signInBody("carol@example.com", "anything"),
	} {
		if st, _, out := e.toolkit(toolkitSignIn, body, nil); st != 400 || toolkitError(out) != "INVALID_LOGIN_CREDENTIALS" || out["idToken"] != nil {
			t.Errorf("%s: %d %v", what, st, out)
		}
	}

	// Spec: emulation-profiles / Tenant or malformed request
	for body, want := range map[string]string{
		`{"email": "alice@example.com", "password": "alice-pass", "tenantId": "t1"}`: "UNSUPPORTED_TENANT_OPERATION",
		`{"email": "alice@example.com"}`:                                             "MISSING_PASSWORD",
		`{"password": "alice-pass"}`:                                                 "INVALID_EMAIL",
		`[]`:                                                                         "INVALID_ARGUMENT",
		`{"email": "alice@example.com"`:                                              "INVALID_ARGUMENT",
		`{"email": "a@x.test", "email": "alice@example.com", "password": "alice-pass"}`: "INVALID_ARGUMENT",
	} {
		if st, _, out := e.toolkit(toolkitSignIn, body, nil); st != 400 || toolkitError(out) != want || out["idToken"] != nil {
			t.Errorf("%s: %d %v, want %s", body, st, out, want)
		}
	}
	if st, _, out := e.toolkit(toolkitSignIn, "not json", nil); st != 400 || toolkitError(out) != "INVALID_ARGUMENT" {
		t.Errorf("a form body: %d %v", st, out)
	}

	// Spec: emulation-profiles / Disabled user
	d := newToolkit(t, "", func(c *config.Config) { c.Users[0].Disabled = true })
	if st, _, out := d.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil); st != 400 || toolkitError(out) != "USER_DISABLED" || out["idToken"] != nil {
		t.Errorf("disabled user: %d %v", st, out)
	}

	// Spec: emulation-profiles / Toolkit client's fault applies
	e.setClientFault("web", "firebase_wrong_project")
	st, _, out = e.toolkit(toolkitSignIn, signInBody("Alice@Example.com", "alice-pass"), nil)
	id, _ = out["idToken"].(string)
	if st != 200 || e.idClaims(id)["aud"] != "wrong-project-id" {
		t.Errorf("fault: %d %v", st, out)
	}

	// Duplicate emails sign nobody in.
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.Email = "ALICE@example.com"; return nil }); err != nil {
		t.Fatal(err)
	}
	if st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil); st != 400 || toolkitError(out) != "INVALID_LOGIN_CREDENTIALS" {
		t.Errorf("shared email: %d %v", st, out)
	}
}

func TestFirebaseToolkitErrors(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)

	// Spec: emulation-profiles / Error body (Firebase)
	st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "wrong"), nil)
	er, _ := out["error"].(map[string]any)
	errs, _ := er["errors"].([]any)
	var first map[string]any
	if len(errs) == 1 {
		first, _ = errs[0].(map[string]any)
	}
	if st != 400 || er["code"] != float64(400) || er["message"] != "INVALID_LOGIN_CREDENTIALS" || first["message"] != "INVALID_LOGIN_CREDENTIALS" ||
		first["domain"] != "global" || first["reason"] != "invalid" {
		t.Errorf("error body: %d %v", st, out)
	}
	for _, path := range []string{toolkitSignIn, toolkitLookup} {
		if st, _, _ := e.call(http.MethodGet, path, nil, nil); st != 405 {
			t.Errorf("GET on %s: %d", path, st)
		}
	}
}

func TestFirebaseToolkitPaths(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Paths without a toolkit client
	for name, e := range map[string]*env{"no toolkit client": newFirebase(t, firebaseBlock, nil), "no profile": newEnvJSON(t, "", nil)} {
		if st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil); st != 404 {
			t.Errorf("%s: sign-in %d %v", name, st, out)
		}
		if st, _, out := e.toolkit(toolkitFinalize, `{}`, nil); st != 404 {
			t.Errorf("%s: finalize %d %v", name, st, out)
		}
	}

	// A toolkit client changed in the admin UI to ask for consent is
	// refused, as loading refuses one.
	e := newToolkit(t, "", nil)
	c, _ := e.srv.store.Client("web")
	c.Consent = true
	if err := e.srv.store.PutClient(c, false); err != nil {
		t.Fatal(err)
	}
	st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil)
	if st != 400 || toolkitError(out) != "OPERATION_NOT_ALLOWED" || out["idToken"] != nil {
		t.Errorf("toolkit client asking for consent: %d %v", st, out)
	}

	// Spec: emulation-profiles / Toolkit client deleted
	if err := e.srv.store.DeleteClient("web"); err != nil {
		t.Fatal(err)
	}
	st, _, out = e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil)
	if st != 400 || toolkitError(out) != "CONFIGURATION_NOT_FOUND" || out["idToken"] != nil {
		t.Errorf("toolkit client deleted: %d %v", st, out)
	}
}

func TestFirebaseToolkitAPIKey(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Wrong or missing key
	e := newToolkit(t, `, "api_key": "test-key"`, nil)
	for _, q := range []string{"?key=other", ""} {
		st, _, out := e.toolkit(toolkitSignIn+q, signInBody("alice@example.com", "alice-pass"), nil)
		er, _ := out["error"].(map[string]any)
		if st != 400 || toolkitError(out) != "API key not valid. Please pass a valid API key." || er["status"] != "INVALID_ARGUMENT" || out["idToken"] != nil {
			t.Errorf("key %q: %d %v", q, st, out)
		}
	}
	// Checked before the body is read: a malformed body still gets the
	// key's error.
	if st, _, out := e.toolkit(toolkitSignIn+"?key=other", `{`, nil); st != 400 || toolkitError(out) != "API key not valid. Please pass a valid API key." {
		t.Errorf("wrong key and a malformed body: %d %v", st, out)
	}
	if st, _, out := e.toolkit(toolkitSignIn+"?key=test-key", signInBody("alice@example.com", "alice-pass"), nil); st != 200 || out["idToken"] == nil {
		t.Errorf("right key: %d %v", st, out)
	}

	// Spec: emulation-profiles / Any key without the setting
	n := newToolkit(t, "", nil)
	if st, _, out := n.toolkit(toolkitSignIn+"?key=anything", signInBody("alice@example.com", "alice-pass"), nil); st != 200 || out["idToken"] == nil {
		t.Errorf("any key without the setting: %d %v", st, out)
	}
}

// totpAlice is a mutation for newToolkit: alice has TOTP (seed
// JBSWY3DPEHPK3PXP) from the config file, and web's MFA is optional.
func totpAlice(c *config.Config) {
	c.Users[0].TOTPSecret = bobSeed
	c.Clients[0].MFA = "optional"
}

// mfaInfo is the first entry of a sign-in answer's mfaInfo.
func mfaInfo(out map[string]any) map[string]any {
	list, _ := out["mfaInfo"].([]any)
	if len(list) == 0 {
		return nil
	}
	m, _ := list[0].(map[string]any)
	return m
}

func TestFirebaseToolkitSecondFactor(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / User with TOTP under an optional policy
	e := newToolkit(t, "", totpAlice)
	var ids []any
	for range 2 {
		st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil)
		info := mfaInfo(out)
		enrolled, _ := info["enrolledAt"].(string)
		_, perr := time.Parse(time.RFC3339, enrolled)
		if st != 200 || out["mfaPendingCredential"] == nil || out["localId"] != "alice" || out["email"] != "alice@example.com" ||
			!reflect.DeepEqual(info["totpInfo"], map[string]any{}) || info["mfaEnrollmentId"] == nil || perr != nil ||
			info["displayName"] == nil || info["factorId"] != nil || out["idToken"] != nil || out["refreshToken"] != nil {
			t.Errorf("sign-in needing TOTP: %d %v", st, out)
		}
		ids = append(ids, info["mfaEnrollmentId"])
	}
	if ids[0] != ids[1] {
		t.Errorf("enrollment IDs differ: %v", ids)
	}
	if !e.user("alice").LastLogin.IsZero() {
		t.Errorf("last sign-in time set before the second factor")
	}

	// Spec: emulation-profiles / Second factor required without TOTP
	r := newToolkit(t, "", func(c *config.Config) { c.Clients[0].MFA = "required" })
	st, _, out := r.toolkit(toolkitSignIn, signInBody("bob@x.test", "bob-pass"), nil)
	er, _ := out["error"].(map[string]any)
	if msg, _ := er["message"].(string); st != 400 || !strings.HasPrefix(msg, "OPERATION_NOT_ALLOWED : ") || out["idToken"] != nil || out["mfaPendingCredential"] != nil {
		t.Errorf("MFA required without TOTP: %d %v", st, out)
	}
}

// pendingSignIn signs alice in at the sign-in path, which must answer
// with a pending credential, and returns it and the enrollment ID.
func (e *env) pendingSignIn(email, password string) (pending, enrollment string) {
	e.t.Helper()
	st, _, out := e.toolkit(toolkitSignIn, signInBody(email, password), nil)
	pending, _ = out["mfaPendingCredential"].(string)
	enrollment, _ = mfaInfo(out)["mfaEnrollmentId"].(string)
	if st != 200 || pending == "" || enrollment == "" {
		e.t.Fatalf("sign-in needing a second factor: %d %v", st, out)
	}
	return pending, enrollment
}

// finalizeBody is an mfaSignIn:finalize request body with a TOTP code;
// empty values are left out.
func finalizeBody(pending, enrollment, code string) string {
	m := map[string]any{}
	if pending != "" {
		m["mfaPendingCredential"] = pending
	}
	if enrollment != "" {
		m["mfaEnrollmentId"] = enrollment
	}
	if code != "" {
		m["totpVerificationInfo"] = map[string]any{"verificationCode": code}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func TestFirebaseToolkitFinalize(t *testing.T) {
	t.Parallel()

	// Spec: emulation-profiles / Sign-in finished with TOTP
	e := newToolkit(t, "", totpAlice)
	pending, enrollment := e.pendingSignIn("alice@example.com", "alice-pass")
	st, _, out := e.toolkit(toolkitFinalize+"?key=k", finalizeBody(pending, enrollment, bobCode()), nil)
	id, _ := out["idToken"].(string)
	if st != 200 || len(out) != 2 || id == "" || out["refreshToken"] == nil {
		t.Fatalf("finalize: %d %v", st, out)
	}
	c := e.idClaims(id)
	fb, _ := c["firebase"].(map[string]any)
	if c["aud"] != "demo-idpify" || amrOf(c) != "pwd,otp,mfa" || fb["sign_in_provider"] != "password" ||
		fb["sign_in_second_factor"] != "totp" || fb["second_factor_identifier"] != enrollment {
		t.Errorf("ID token after TOTP: %v", c)
	}
	if e.user("alice").LastLogin.IsZero() {
		t.Errorf("last sign-in time not set after the second factor")
	}
	// The account record lists the enrollment, as Firebase's does.
	_, _, look := e.toolkit(toolkitLookup, `{"idToken": "`+id+`"}`, nil)
	if users, _ := look["users"].([]any); len(users) != 1 || mfaInfo(users[0].(map[string]any))["mfaEnrollmentId"] != enrollment {
		t.Errorf("lookup after TOTP: %v", look)
	}

	// Spec: emulation-profiles / Wrong or reused code
	// alice's code was accepted just now; codeAt gives the code of a time.
	w := newToolkit(t, "", totpAlice)
	pending, enrollment = w.pendingSignIn("alice@example.com", "alice-pass")
	accepted := time.Now()
	used := codeAt(accepted)
	if st, _, out := w.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, used), nil); st != 200 {
		t.Fatalf("first finalize: %d %v", st, out)
	}
	pending, _ = w.pendingSignIn("alice@example.com", "alice-pass")
	wrong := "000000"
	if wrong == used {
		wrong = "111111"
	}
	for _, code := range []string{wrong, used} {
		if st, _, out := w.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, code), nil); st != 400 || toolkitError(out) != "INVALID_CODE" || out["idToken"] != nil {
			t.Errorf("code %s: %d %v", code, st, out)
		}
	}
	if st, _, out := w.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, codeAt(accepted.Add(30*time.Second))), nil); st != 200 || out["idToken"] == nil {
		t.Errorf("code of the next time step: %d %v", st, out)
	}

	// Spec: emulation-profiles / Invalid pending credential
	v := newToolkit(t, "", totpAlice)
	clock := v.clock()
	done, enrollment := v.pendingSignIn("alice@example.com", "alice-pass")
	if st, _, out := v.toolkit(toolkitFinalize, finalizeBody(done, enrollment, bobCode()), nil); st != 200 {
		t.Fatalf("finalize: %d %v", st, out)
	}
	old, _ := v.pendingSignIn("alice@example.com", "alice-pass")
	clock.add(11 * time.Minute)
	for what, c := range map[string]struct{ pending, want string }{
		"no pending credential": {"", "MISSING_MFA_PENDING_CREDENTIAL"},
		"unknown":               {"unknown", "INVALID_MFA_PENDING_CREDENTIAL"},
		"used":                  {done, "INVALID_MFA_PENDING_CREDENTIAL"},
		"11 minutes old":        {old, "INVALID_MFA_PENDING_CREDENTIAL"},
	} {
		if st, _, out := v.toolkit(toolkitFinalize, finalizeBody(c.pending, enrollment, bobCode()), nil); st != 400 || toolkitError(out) != c.want || out["idToken"] != nil {
			t.Errorf("%s: %d %v, want %s", what, st, out, c.want)
		}
	}

	// Spec: emulation-profiles / Enrollment ID missing or wrong
	x := newToolkit(t, "", func(c *config.Config) { totpAlice(c); c.Users[1].TOTPSecret = bobSeed })
	_, bobEnrollment := x.pendingSignIn("bob@x.test", "bob-pass")
	pending, enrollment = x.pendingSignIn("alice@example.com", "alice-pass")
	for what, c := range map[string]struct{ enrollment, want string }{
		"no enrollment ID":    {"", "MISSING_MFA_ENROLLMENT_ID"},
		"bob's enrollment ID": {bobEnrollment, "MFA_ENROLLMENT_NOT_FOUND"},
	} {
		if st, _, out := x.toolkit(toolkitFinalize, finalizeBody(pending, c.enrollment, bobCode()), nil); st != 400 || toolkitError(out) != c.want || out["idToken"] != nil {
			t.Errorf("%s: %d %v, want %s", what, st, out, c.want)
		}
	}
	if st, _, out := x.toolkit(toolkitFinalize, finalizeBody(pending, "", ""), nil); st != 400 || toolkitError(out) != "MISSING_MFA_ENROLLMENT_ID" {
		t.Errorf("no enrollment ID and no code: %d %v", st, out)
	}
	if st, _, out := x.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, ""), nil); st != 400 || toolkitError(out) != "MISSING_CODE" {
		t.Errorf("no code: %d %v", st, out)
	}
	if st, _, out := x.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, bobCode()), nil); st != 200 || out["idToken"] == nil {
		t.Errorf("the right enrollment ID after the refusals: %d %v", st, out)
	}

	// Spec: emulation-profiles / User disabled before the second factor
	pending, enrollment = e.pendingSignIn("alice@example.com", "alice-pass")
	if _, err := e.srv.store.UpdateUser("alice", func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if st, _, out := e.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, codeAt(time.Now().Add(30*time.Second))), nil); st != 400 || toolkitError(out) != "USER_DISABLED" || out["idToken"] != nil {
		t.Errorf("user disabled before the second factor: %d %v", st, out)
	}

	// /test/reset forgets sign-ins waiting for a second factor.
	r := newToolkit(t, "", totpAlice)
	pending, enrollment = r.pendingSignIn("alice@example.com", "alice-pass")
	if st, body := r.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if st, _, out := r.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, bobCode()), nil); st != 400 || toolkitError(out) != "INVALID_MFA_PENDING_CREDENTIAL" {
		t.Errorf("pending credential after /test/reset: %d %v", st, out)
	}
}

// codeAt is the TOTP code of seed JBSWY3DPEHPK3PXP at time at.
func codeAt(at time.Time) string {
	c, _ := totp.Code(bobSeed, at)
	return c
}

// signedIn signs the user in at the sign-in path and returns the answer.
func (e *env) signedIn(email, password string) map[string]any {
	e.t.Helper()
	st, _, out := e.toolkit(toolkitSignIn, signInBody(email, password), nil)
	if st != 200 || out["idToken"] == nil {
		e.t.Fatalf("sign-in of %s: %d %v", email, st, out)
	}
	return out
}

func TestFirebaseToolkitLookup(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)

	// Spec: emulation-profiles / Lookup after sign-in
	before := time.Now().Add(-time.Second)
	tok := e.signedIn("alice@example.com", "alice-pass")["idToken"].(string)
	st, _, out := e.toolkit(toolkitLookup+"?key=k", `{"idToken": "`+tok+`"}`, nil)
	users, _ := out["users"].([]any)
	var u map[string]any
	if len(users) == 1 {
		u, _ = users[0].(map[string]any)
	}
	providers, _ := u["providerUserInfo"].([]any)
	var p map[string]any
	if len(providers) == 1 {
		p, _ = providers[0].(map[string]any)
	}
	last, _ := u["lastLoginAt"].(string)
	ms, _ := strconv.ParseInt(last, 10, 64)
	if st != 200 || u["localId"] != "alice" || u["email"] != "alice@example.com" || u["emailVerified"] != true ||
		u["displayName"] != "Alice Liddell" || p["providerId"] != "password" || ms < before.UnixMilli() || u["createdAt"] == nil {
		t.Errorf("lookup: %d %v", st, out)
	}

	// Spec: emulation-profiles / Invalid ID tokens
	e.setClientFault("web", "bad_signature")
	broken := e.signedIn("alice@example.com", "alice-pass")["idToken"].(string)
	e.setClientFault("web", "expired")
	expired := e.signedIn("alice@example.com", "alice-pass")["idToken"].(string)
	e.setClientFault("web", "firebase_wrong_project")
	wrong := e.signedIn("alice@example.com", "alice-pass")["idToken"].(string)
	e.setClientFault("web", "")
	access := e.testToken("web", "alice", "openid")["access_token"].(string)
	for what, tok := range map[string]string{"broken signature": broken, "expired": expired, "wrong project": wrong,
		"access token": access, "garbage": "garbage"} {
		body, _ := json.Marshal(map[string]any{"idToken": tok})
		if st, _, out := e.toolkit(toolkitLookup, string(body), nil); st != 400 || toolkitError(out) != "INVALID_ID_TOKEN" || out["users"] != nil {
			t.Errorf("%s: %d %v", what, st, out)
		}
	}

	// Spec: emulation-profiles / User deleted or disabled
	alice := e.signedIn("alice@example.com", "alice-pass")["idToken"].(string)
	bob := e.signedIn("bob@x.test", "bob-pass")["idToken"].(string)
	if err := e.srv.store.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.store.UpdateUser(e.user("bob").ID, func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]string{alice: "USER_NOT_FOUND", bob: "USER_DISABLED"} {
		if st, _, out := e.toolkit(toolkitLookup, `{"idToken": "`+tok+`"}`, nil); st != 400 || toolkitError(out) != want {
			t.Errorf("want %s: %d %v", want, st, out)
		}
	}
}

func TestFirebaseToolkitRefresh(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)

	// Spec: emulation-profiles / Refresh
	signIn := e.signedIn("alice@example.com", "alice-pass")
	rt := signIn["refreshToken"].(string)
	first := e.idClaims(signIn["idToken"].(string))
	time.Sleep(1100 * time.Millisecond) // a later iat, in seconds
	for _, body := range []string{"grant_type=refresh_token&refresh_token=" + rt, `{"grant_type": "refresh_token", "refresh_token": "` + rt + `"}`} {
		st, _, out := e.toolkit(secureToken+"?key=k", body, nil)
		id, _ := out["id_token"].(string)
		if st != 200 || out["user_id"] != "alice" || out["project_id"] != "demo-idpify" || out["token_type"] != "Bearer" ||
			out["refresh_token"] != rt || id == "" || out["access_token"] != id || out["expires_in"] != "3600" {
			t.Errorf("refresh with %s: %d %v", body[:5], st, out)
			continue
		}
		c := e.idClaims(id)
		if c["auth_time"] != first["auth_time"] || !laterIat(c, first) || c["aud"] != "demo-idpify" || c["sub"] != "alice" {
			t.Errorf("refreshed ID token %v, first %v", c, first)
		}
	}

	// Spec: emulation-profiles / Refresh refused
	other := e.firebaseFlow("web", "openid offline_access")["refresh_token"].(string)
	for body, want := range map[string]string{
		"grant_type=refresh_token&refresh_token=unknown":    "INVALID_REFRESH_TOKEN",
		"grant_type=refresh_token&refresh_token=" + other:   "INVALID_REFRESH_TOKEN",
		"grant_type=refresh_token":                          "MISSING_REFRESH_TOKEN",
		"grant_type=authorization_code&refresh_token=" + rt: "INVALID_GRANT_TYPE",
	} {
		if st, _, out := e.toolkit(secureToken, body, nil); st != 400 || toolkitError(out) != want || out["id_token"] != nil {
			t.Errorf("%s: %d %v, want %s", body, st, out, want)
		}
	}
	// The token endpoint's refresh token still works there.
	if st, out := e.refreshWith(other); st != 200 {
		t.Errorf("the token endpoint's refresh token after the Secure Token path: %d %v", st, out)
	}

	// Spec: emulation-profiles / Toolkit refresh token at the token endpoint
	if st, out := e.refreshWith(rt); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("toolkit refresh token at /token: %d %v", st, out)
	}
	if st, _, out := e.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+rt, nil); st != 200 {
		t.Errorf("toolkit refresh token after /token: %d %v", st, out)
	}

	// Spec: emulation-profiles / User disabled or deleted after sign-in
	alice := e.signedIn("alice@example.com", "alice-pass")["refreshToken"].(string)
	bob := e.signedIn("bob@x.test", "bob-pass")["refreshToken"].(string)
	if _, err := e.srv.store.UpdateUser("alice", func(u *store.User) error { u.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.store.DeleteUser(e.user("bob").ID); err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]string{alice: "USER_DISABLED", bob: "USER_NOT_FOUND"} {
		if st, _, out := e.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+tok, nil); st != 400 || toolkitError(out) != want {
			t.Errorf("want %s: %d %v", want, st, out)
		}
	}

	// Spec: emulation-profiles / Sign-in finished with TOTP
	// (the refreshed ID token keeps the second factor).
	f := newToolkit(t, "", totpAlice)
	pending, enrollment := f.pendingSignIn("alice@example.com", "alice-pass")
	_, _, out := f.toolkit(toolkitFinalize, finalizeBody(pending, enrollment, bobCode()), nil)
	rt, _ = out["refreshToken"].(string)
	st, _, out := f.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+rt, nil)
	id, _ := out["id_token"].(string)
	if st != 200 || id == "" {
		t.Fatalf("refresh after TOTP: %d %v", st, out)
	}
	c := f.idClaims(id)
	fb, _ := c["firebase"].(map[string]any)
	if amrOf(c) != "pwd,otp,mfa" || fb["sign_in_second_factor"] != "totp" || fb["second_factor_identifier"] != enrollment {
		t.Errorf("refreshed ID token after TOTP: %v", c)
	}
}

// A toolkit refresh token is saved with the other refresh tokens and stays
// a toolkit one after a restart.
func TestFirebaseToolkitRefreshSurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	e := newToolkit(t, "", func(c *config.Config) { c.InMemory, c.DataDir, c.Sessions.Persist = false, dir, true })
	rt := e.signedIn("alice@example.com", "alice-pass")["refreshToken"].(string)

	e.crashRestart(nil)

	if st, _, out := e.toolkit(secureToken, "grant_type=refresh_token&refresh_token="+rt, nil); st != 200 || out["id_token"] == nil {
		t.Errorf("toolkit refresh token after a restart: %d %v", st, out)
	}
	if st, out := e.refreshWith(rt); st != 400 || out["error"] != "invalid_grant" {
		t.Errorf("toolkit refresh token at /token after a restart: %d %v", st, out)
	}
}

// newToolkitSPA is the Firebase profile with toolkit client spa, whose
// redirect URI is https://app.test/callback.
func newToolkitSPA(t *testing.T) *env {
	t.Helper()
	return newFirebase(t, firebaseWith(`"toolkit_client": "spa"`), func(c *config.Config) {
		c.Clients[1].RedirectURIs = []string{"https://app.test/callback"}
	})
}

// fromOrigin sets Origin and more request headers (name, value pairs).
func fromOrigin(origin string, kv ...string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Origin", origin)
		for i := 0; i+1 < len(kv); i += 2 {
			r.Header.Set(kv[i], kv[i+1])
		}
	}
}

func TestFirebaseToolkitCORS(t *testing.T) {
	t.Parallel()
	e := newToolkitSPA(t)

	// Spec: emulation-profiles / Sign-in from the app's origin
	st, h, _ := e.call(http.MethodOptions, toolkitSignIn+"?key=k", nil, fromOrigin("https://app.test",
		"Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "content-type, x-client-version, x-firebase-gmpid"))
	allowed := strings.ToLower(h.Get("Access-Control-Allow-Headers"))
	if st != 204 || h.Get("Access-Control-Allow-Origin") != "https://app.test" || h.Get("Access-Control-Allow-Credentials") != "" ||
		!strings.Contains(allowed, "content-type") || !strings.Contains(allowed, "x-client-version") || !strings.Contains(allowed, "x-firebase-gmpid") ||
		!strings.Contains(h.Get("Access-Control-Allow-Methods"), "POST") {
		t.Errorf("preflight: %d %v", st, h)
	}
	st, h, out := e.toolkit(toolkitSignIn+"?key=k", signInBody("alice@example.com", "alice-pass"), fromOrigin("https://app.test"))
	if st != 200 || out["idToken"] == nil || h.Get("Access-Control-Allow-Origin") != "https://app.test" || h.Get("Access-Control-Allow-Credentials") != "" ||
		!slices.Contains(h.Values("Vary"), "Origin") {
		t.Errorf("sign-in from the app's origin: %d %v %v", st, h, out)
	}
	// The other toolkit paths answer the same way.
	rt, _ := out["refreshToken"].(string)
	for path, body := range map[string]string{toolkitLookup: `{"idToken": "` + out["idToken"].(string) + `"}`,
		secureToken: "grant_type=refresh_token&refresh_token=" + rt, toolkitFinalize: `{}`, toolkitSignUp: `{}`} {
		if _, h, _ := e.toolkit(path, body, fromOrigin("https://app.test")); h.Get("Access-Control-Allow-Origin") != "https://app.test" {
			t.Errorf("%s from the app's origin: %v", path, h)
		}
	}
	// Without Origin, as from a server or a script, nothing changes.
	if st, h, _ := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil); st != 200 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("sign-in without Origin: %d %v", st, h)
	}

	// Spec: emulation-profiles / Origin not allowed
	n := newToolkitSPA(t)
	st, h, out = n.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), fromOrigin("https://evil.test"))
	if st != 403 || h.Get("Access-Control-Allow-Origin") != "" || out["idToken"] != nil {
		t.Errorf("sign-in from another origin: %d %v %v", st, h, out)
	}
	if !n.user("alice").LastLogin.IsZero() {
		t.Errorf("last sign-in time set by a refused origin")
	}
	st, h, _ = n.call(http.MethodOptions, toolkitSignIn, nil, fromOrigin("https://evil.test", "Access-Control-Request-Method", "POST"))
	if st != 403 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("preflight from another origin: %d %v", st, h)
	}
}
