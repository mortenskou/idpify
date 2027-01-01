package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

var reSignOutToken = regexp.MustCompile(`name="token" value="([^"]+)"`)

const signOutQuestion = "Which account do you want to sign out of?"

// signOutPick posts the sign-out picker's form for account.
func (b *browser) signOutPick(page, account string) (*http.Response, string) {
	b.e.t.Helper()
	return b.post("/logout/account", url.Values{"token": {match(b.e.t, reSignOutToken, page)}, "account": {account}})
}

// Spec: emulation-profiles / Sign-out picker shown
func TestSignOutPickerShown(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	res, page := b.signOut("/logout")
	if res.StatusCode != 200 || !strings.Contains(page, signOutQuestion) || !strings.Contains(page, "alice@x.test") || !strings.Contains(page, "carol@example.com") {
		t.Fatalf("no sign-out picker: %d", res.StatusCode)
	}
	if e.liveSessions("alice") != 1 || e.liveSessions("carol") != 1 {
		t.Fatal("a session ended before the pick")
	}
}

// Spec: emulation-profiles / Account picked to sign out
func TestSignOutPickerPick(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	_, page := b.signOut("/logout?client_id=web&post_logout_redirect_uri=" + url.QueryEscape("http://app.test/"))
	res, _ := b.follow(b.signOutPick(page, e.handleOf("alice")))
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "http://app.test/") {
		t.Fatalf("not sent on: %d %q", res.StatusCode, loc)
	}
	if e.liveSessions("alice") != 0 || e.liveSessions("carol") != 1 {
		t.Fatalf("sessions: alice %d carol %d", e.liveSessions("alice"), e.liveSessions("carol"))
	}
}

// Spec: emulation-profiles / Sign-out pick with a wrong token
func TestSignOutPickerWrongToken(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	b.signOut("/logout")
	res, _ := b.post("/logout/account", url.Values{"token": {"wrong"}, "account": {e.handleOf("alice")}})
	if res.StatusCode != 400 || e.liveSessions("alice") != 1 || e.liveSessions("carol") != 1 {
		t.Fatalf("wrong token: %d", res.StatusCode)
	}
}

// Spec: emulation-profiles / Sign-out pick of another browser's account
func TestSignOutPickerOtherBrowser(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	e.signIn("dave", "dave-pass")
	b := e.twoAccounts()
	_, page := b.signOut("/logout")
	if res, _ := b.signOutPick(page, e.handleOf("dave")); res.StatusCode != 400 || e.liveSessions("dave") != 1 {
		t.Fatalf("other browser's account: %d", res.StatusCode)
	}
}

// Spec: emulation-profiles / One account signs out without a page
func TestSignOutPickerOneAccount(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b, _ := e.signIn("alice", "alice-pass")
	if _, page := b.signOut("/logout"); strings.Contains(page, signOutQuestion) || e.liveSessions("alice") != 0 {
		t.Fatal("one account: picker shown or not signed out")
	}
}

// Spec: emulation-profiles / logout_hint names the account
func TestSignOutLogoutHint(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	if _, page := b.signOut("/logout?logout_hint=" + url.QueryEscape("Alice@X.test")); strings.Contains(page, signOutQuestion) {
		t.Fatal("picker shown despite the hint")
	}
	if e.liveSessions("alice") != 0 || e.liveSessions("carol") != 1 {
		t.Fatalf("sessions: alice %d carol %d", e.liveSessions("alice"), e.liveSessions("carol"))
	}
}

// Spec: emulation-profiles / Signed-out account on the picker
func TestSignedOutTile(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b, _ := e.signIn("alice", "alice-pass")
	b.signOut("/logout")
	page := b.pickerPage(webQuery, "Pick an account")
	if !strings.Contains(page, "alice@x.test") || !strings.Contains(page, "Signed out") {
		t.Fatal("signed-out account not on the picker")
	}
}

// Spec: emulation-profiles / Picking a signed-out account
func TestSignedOutTilePick(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b, _ := e.signIn("alice", "alice-pass")
	b.signOut("/logout")
	page := b.pickerPage(webQuery, "Pick an account")
	res, body := b.follow(b.pick(page, "out:"+e.user("alice").ID))
	if res.StatusCode != 200 || !strings.Contains(body, `name="username" value="alice"`) {
		t.Fatalf("no prefilled sign-in page: %d", res.StatusCode)
	}
	res, _ = b.follow(b.password(body, "alice", "alice-pass"))
	if u := e.codeUser(callbackParams(t, res).Get("code")); u != "alice" {
		t.Fatalf("code for %s", u)
	}
	if page := b.pickerPage(with(webQuery, "prompt", "select_account"), "Pick an account"); strings.Contains(page, "Signed out") {
		t.Fatal("still marked signed out")
	}
}

// Spec: emulation-profiles / Signed-out accounts need a sign-in for prompt=none
func TestSignedOutTilePromptNone(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b, _ := e.signIn("alice", "alice-pass")
	b.signOut("/logout")
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "prompt", "none").Encode()))
	if cb := callbackParams(t, res); cb.Get("error") != "login_required" {
		t.Fatalf("callback %v", cb)
	}
}

// newHDEnv is the Google profile with hosted domain x.test (alice's) and
// erin at gmail.test.
func newHDEnv(t *testing.T) *env {
	t.Helper()
	e := newGoogle(t, `"emulate": {"profile": "google", "google": {"hosted_domains": ["x.test"]}},`, nil)
	h, _ := store.HashPassword("erin-pass")
	if _, err := e.srv.store.CreateUser(&store.User{Username: "erin", Email: "erin@gmail.test", Name: "Erin", PasswordHash: h}); err != nil {
		t.Fatal(err)
	}
	return e
}

// Spec: emulation-profiles / hd limits the chooser
func TestGoogleHDChooser(t *testing.T) {
	t.Parallel()
	e := newHDEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	b.addAccount("erin")
	page := b.pickerPage(with(webQuery, "prompt", "select_account", "hd", "x.test"), "Choose an account")
	if !strings.Contains(page, "alice@x.test") || strings.Contains(page, "erin@gmail.test") {
		t.Fatal("chooser not limited to x.test")
	}
	page = b.pickerPage(with(webQuery, "prompt", "select_account", "hd", "*"), "Choose an account")
	if !strings.Contains(page, "alice@x.test") || strings.Contains(page, "erin@gmail.test") {
		t.Fatal("hd=* lists an account without a hosted domain")
	}
}

// Spec: emulation-profiles / hd with no matching account
func TestGoogleHDNoMatch(t *testing.T) {
	t.Parallel()
	e := newHDEnv(t)
	b, _ := e.signIn("erin", "erin-pass")
	res, body := b.follow(b.get("/authorize?" + with(webQuery, "hd", "x.test").Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Fatalf("not the sign-in page: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}
