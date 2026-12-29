package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Sign-up and the sign-in errors without email enumeration protection
// (openspec change firebase-sign-up).

const toolkitSignUp = "/identitytoolkit.googleapis.com/v1/accounts:signUp"

func signUpBody(kv ...string) string {
	m := map[string]any{"returnSecureToken": true}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// Spec: emulation-profiles / Defaults
func TestFirebaseSignUpDefaults(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, "", nil)
	n := len(e.srv.store.Users())
	if st, _, out := e.toolkit(toolkitSignUp, signUpBody("email", "new@example.com", "password", "secret1"), nil); st != 400 || toolkitError(out) != "ADMIN_ONLY_OPERATION" {
		t.Errorf("sign-up: %d %v", st, out)
	}
	if st, _, out := e.toolkit(toolkitSignIn, signInBody("nobody@example.com", "x"), nil); st != 400 || toolkitError(out) != "INVALID_LOGIN_CREDENTIALS" {
		t.Errorf("unknown email: %d %v", st, out)
	}
	if len(e.srv.store.Users()) != n {
		t.Error("a user was created")
	}
}

// Spec: emulation-profiles / Sign-in errors without enumeration protection
func TestFirebaseSignInWithoutProtection(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, `, "email_enumeration_protection": false`, nil)
	if _, err := e.srv.store.CreateUser(&store.User{Username: "carol", Email: "carol@example.com"}); err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]struct{ body, want string }{
		"wrong password":        {signInBody("alice@example.com", "wrong"), "INVALID_PASSWORD"},
		"unknown email":         {signInBody("nobody@example.com", "alice-pass"), "EMAIL_NOT_FOUND"},
		"user with no password": {signInBody("carol@example.com", "anything"), "INVALID_PASSWORD"},
	} {
		if st, _, out := e.toolkit(toolkitSignIn, c.body, nil); st != 400 || toolkitError(out) != c.want || out["idToken"] != nil {
			t.Errorf("%s: %d %v, want %s", what, st, out, c.want)
		}
	}
	if st, _, out := e.toolkit(toolkitSignIn, signInBody("alice@example.com", "alice-pass"), nil); st != 200 {
		t.Errorf("right password: %d %v", st, out)
	}
}

// Spec: emulation-profiles / Sign-up
func TestFirebaseSignUp(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	e := newToolkit(t, `, "sign_up": true`, func(c *config.Config) {
		c.Provisioning = []config.ProvisioningSeed{{ID: "app", Name: "The app", BaseURL: f.base, Token: "s3cret",
			Deprovision: config.DeprovisionDisable, PatchStyle: config.PatchStandard}}
	})
	st, _, out := e.toolkit(toolkitSignUp+"?key=k", signUpBody("email", "New@Example.com", "password", "secret1", "displayName", "New User"), nil)
	if st != 200 || out["kind"] != "identitytoolkit#SignupNewUserResponse" || out["email"] != "new@example.com" ||
		out["localId"] == nil || out["refreshToken"] == nil || out["expiresIn"] != "3600" {
		t.Fatalf("sign-up: %d %v", st, out)
	}
	id, _ := out["idToken"].(string)
	c := e.idClaims(id)
	fb, _ := c["firebase"].(map[string]any)
	if fb["sign_in_provider"] != "password" || c["email_verified"] != false || amrOf(c) != "pwd" || c["aud"] != "demo-idpify" {
		t.Errorf("ID token %v", c)
	}
	if _, u := f.user("new@example.com"); u == nil {
		t.Errorf("not provisioned: %v", f.lines())
	}
	st, _, in := e.toolkit(toolkitSignIn, signInBody("new@example.com", "secret1"), nil)
	if st != 200 || in["localId"] != out["localId"] {
		t.Errorf("sign-in: %d %v", st, in)
	}
	st, _, look := e.toolkit(toolkitLookup, `{"idToken": "`+id+`"}`, nil)
	users, _ := look["users"].([]any)
	if st != 200 || len(users) != 1 || users[0].(map[string]any)["emailVerified"] != false || users[0].(map[string]any)["displayName"] != "New User" {
		t.Errorf("lookup: %d %v", st, look)
	}
}

// Spec: emulation-profiles / Refused sign-ups
func TestFirebaseSignUpRefused(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, `, "sign_up": true`, nil)
	n := len(e.srv.store.Users())
	for what, c := range map[string]struct{ body, want string }{
		"anonymous":        {`{}`, "ADMIN_ONLY_OPERATION"},
		"no password":      {signUpBody("email", "new@example.com"), "MISSING_PASSWORD"},
		"no email":         {signUpBody("password", "secret1"), "MISSING_EMAIL"},
		"bad email":        {signUpBody("email", "not-an-email", "password", "secret1"), "INVALID_EMAIL"},
		"weak password":    {signUpBody("email", "new@example.com", "password", "12345"), "WEAK_PASSWORD : Password should be at least 6 characters"},
		"existing email":   {signUpBody("email", "Alice@Example.com", "password", "secret1"), "EMAIL_EXISTS"},
		"tenant":           {signUpBody("email", "new@example.com", "password", "secret1", "tenantId", "t1"), "UNSUPPORTED_TENANT_OPERATION"},
		"existing as name": {signUpBody("email", "bob", "password", "secret1"), "INVALID_EMAIL"},
	} {
		st, _, out := e.toolkit(toolkitSignUp, c.body, nil)
		msg, _ := out["error"].(map[string]any)["message"].(string)
		if st != 400 || (msg != c.want && toolkitError(out) != c.want) || out["idToken"] != nil {
			t.Errorf("%s: %d %v, want %s", what, st, out, c.want)
		}
	}
	if len(e.srv.store.Users()) != n {
		t.Error("a refused sign-up created a user")
	}
}

// Spec: emulation-profiles / Sign-up with a second factor required
func TestFirebaseSignUpMFARequired(t *testing.T) {
	t.Parallel()
	e := newToolkit(t, `, "sign_up": true`, func(c *config.Config) { c.Clients[0].MFA = store.MFARequired })
	n := len(e.srv.store.Users())
	st, _, out := e.toolkit(toolkitSignUp, signUpBody("email", "new@example.com", "password", "secret1"), nil)
	if st != 400 || toolkitError(out) != "OPERATION_NOT_ALLOWED" || len(e.srv.store.Users()) != n {
		t.Fatalf("sign-up: %d %v", st, out)
	}
	if !strings.Contains(out["error"].(map[string]any)["message"].(string), "second factor") {
		t.Errorf("message %v", out)
	}
}
