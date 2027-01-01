package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/store"
)

var (
	rePickToken   = regexp.MustCompile(`name="pick" value="([^"]+)"`)
	rePickReq     = regexp.MustCompile(`name="req" value="([^"]+)"`)
	rePickAccount = regexp.MustCompile(`name="account" value="([^"]+)"`)
)

// newPickerEnv is an Entra (or with google, a Google) server with users
// alice, carol and dave (passwords <name>-pass, MFA optional).
func newPickerEnv(t *testing.T, google bool) *env {
	t.Helper()
	var e *env
	if google {
		e = newGoogle(t, googleBlock, nil)
	} else {
		e = newEnvJSON(t, entraBlock, nil)
	}
	for _, n := range []string{"carol", "dave"} {
		h, _ := store.HashPassword(n + "-pass")
		if _, err := e.srv.store.CreateUser(&store.User{Username: n, Email: n + "@example.com", Name: strings.ToUpper(n[:1]) + n[1:], PasswordHash: h}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// addAccount signs the browser in as user through an authorization
// request with prompt=login, as an app's "switch user" does.
func (b *browser) addAccount(user string) {
	b.e.t.Helper()
	_, body := b.follow(b.get("/authorize?" + with(webQuery, "prompt", "login").Encode()))
	res, _ := b.follow(b.password(body, user, user+"-pass"))
	if callbackParams(b.e.t, res).Get("code") == "" {
		b.e.t.Fatalf("sign-in as %s did not finish", user)
	}
}

// twoAccounts is a browser signed in as alice and then carol.
func (e *env) twoAccounts() *browser {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	b.addAccount("carol")
	return b
}

// codeUser is the username of the user an authorization code was issued to.
func (e *env) codeUser(code string) string {
	e.t.Helper()
	g, ok := e.srv.codes.get(code)
	if !ok {
		e.t.Fatalf("no code %q", code)
	}
	u, err := e.srv.store.User(g.UserID)
	if err != nil {
		e.t.Fatal(err)
	}
	return u.Username
}

// handleOf is the public handle of user's live session.
func (e *env) handleOf(user string) string {
	e.t.Helper()
	u := e.user(user)
	h := ""
	e.srv.sessions.each(func(_ string, s *Session) {
		if s.UserID == u.ID {
			h = s.Handle
		}
	})
	if h == "" {
		e.t.Fatalf("no session of %s", user)
	}
	return h
}

// pickerPage requests q and expects the picker.
func (b *browser) pickerPage(q url.Values, title string) string {
	b.e.t.Helper()
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if res.StatusCode != 200 || !strings.Contains(body, title) {
		b.e.t.Fatalf("no picker: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return body
}

// pick posts the picker's form for account.
func (b *browser) pick(page, account string) (*http.Response, string) {
	b.e.t.Helper()
	return b.post("/authorize/account", url.Values{"req": {match(b.e.t, rePickReq, page)}, "pick": {match(b.e.t, rePickToken, page)}, "account": {account}})
}

// Spec: emulation-profiles / Second account kept
func TestAccountPickerSecondAccountKept(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	if u := e.codeUser(b.code(with(webQuery, "login_hint", "alice"))); u != "alice" {
		t.Fatalf("code for %s", u)
	}
}

// Spec: emulation-profiles / No change without the profile
func TestAccountPickerNoProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := store.HashPassword("carol-pass")
	e.srv.store.CreateUser(&store.User{Username: "carol", PasswordHash: h})
	b := e.twoAccounts()
	if u := e.codeUser(b.code(with(webQuery, "prompt", "select_account"))); u != "carol" {
		t.Fatalf("code for %s", u)
	}
	if b.c.Jar.Cookies(mustURL(e.ts.URL)) != nil {
		for _, c := range b.c.Jar.Cookies(mustURL(e.ts.URL)) {
			if c.Name == accountsCookie {
				t.Fatal("accounts cookie without the profile")
			}
		}
	}
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

// Spec: emulation-profiles / Picker shown for several accounts
func TestAccountPickerShown(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	page := b.pickerPage(webQuery, "Pick an account")
	for _, want := range []string{"alice@x.test", "carol@example.com", "Use another account"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if n := len(rePickAccount.FindAllString(page, -1)); n != 3 {
		t.Errorf("%d choices, want 3", n)
	}
}

// Spec: emulation-profiles / select_account shows the picker
func TestAccountPickerSelectAccount(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, true)
	b, _ := e.signIn("alice", "alice-pass")
	page := b.pickerPage(with(webQuery, "prompt", "select_account"), "Choose an account")
	if !strings.Contains(page, "alice@x.test") {
		t.Fatal("account not listed")
	}
	// One account and no prompt: no page.
	if u := e.codeUser(b.code(webQuery)); u != "alice" {
		t.Fatalf("code for %s", u)
	}
}

// Spec: emulation-profiles / login_hint picks an account
func TestAccountPickerLoginHint(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	if u := e.codeUser(b.code(with(webQuery, "login_hint", "ALICE@X.TEST"))); u != "alice" {
		t.Fatalf("code for %s", u)
	}
}

// Spec: emulation-profiles / Account picked
func TestAccountPickerPick(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	page := b.pickerPage(webQuery, "Pick an account")
	res, _ := b.follow(b.pick(page, e.handleOf("alice")))
	cb := callbackParams(t, res)
	if u := e.codeUser(cb.Get("code")); u != "alice" {
		t.Fatalf("code for %s", u)
	}
	if u := e.codeUser(b.code(with(webQuery, "prompt", "none", "login_hint", "alice"))); u != "alice" {
		t.Fatalf("prompt=none code for %s", u)
	}
}

// Spec: emulation-profiles / Use another account
func TestAccountPickerAnother(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	page := b.pickerPage(webQuery, "Pick an account")
	res, body := b.follow(b.pick(page, "new"))
	if res.StatusCode != 200 || strings.Contains(body, `value="carol"`) {
		t.Fatalf("not a fresh sign-in page: %d", res.StatusCode)
	}
	res, _ = b.follow(b.password(body, "dave", "dave-pass"))
	if u := e.codeUser(callbackParams(t, res).Get("code")); u != "dave" {
		t.Fatalf("code for %s", u)
	}
	page = b.pickerPage(webQuery, "Pick an account")
	if n := len(rePickAccount.FindAllString(page, -1)); n != 4 {
		t.Fatalf("%d choices, want 3 accounts and another", n)
	}
}

// Spec: emulation-profiles / Pick without its token
func TestAccountPickerWrongToken(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	page := b.pickerPage(webQuery, "Pick an account")
	res, _ := b.post("/authorize/account", url.Values{"req": {match(t, rePickReq, page)}, "pick": {"wrong"}, "account": {e.handleOf("alice")}})
	if res.StatusCode != 400 {
		t.Fatalf("wrong token: %d", res.StatusCode)
	}
	if _, acct := b.get("/account"); !strings.Contains(acct, "carol") {
		t.Fatal("active account changed")
	}
}

// Spec: emulation-profiles / Pick of another browser's account
func TestAccountPickerOtherBrowser(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	e.signIn("dave", "dave-pass")
	b := e.twoAccounts()
	page := b.pickerPage(webQuery, "Pick an account")
	if res, _ := b.pick(page, e.handleOf("dave")); res.StatusCode != 400 {
		t.Fatalf("other browser's account: %d", res.StatusCode)
	}
}

// Spec: emulation-profiles / prompt=none needs a selection
func TestAccountPickerPromptNone(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b := e.twoAccounts()
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "prompt", "none").Encode()))
	if cb := callbackParams(t, res); cb.Get("error") != "account_selection_required" {
		t.Fatalf("callback %v", cb)
	}
}

// Spec: emulation-profiles / Sign-out ends the hinted account
func TestAccountPickerSignOutHinted(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, false)
	b, _ := e.signIn("alice", "alice-pass")
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {b.code(webQuery)}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token: %d", st)
	}
	b.addAccount("carol")
	b.signOut("/logout?id_token_hint=" + url.QueryEscape(tok["id_token"].(string)))
	if e.liveSessions("alice") != 0 || e.liveSessions("carol") != 1 {
		t.Fatalf("sessions: alice %d carol %d", e.liveSessions("alice"), e.liveSessions("carol"))
	}
	if u := e.codeUser(b.code(webQuery)); u != "carol" {
		t.Fatalf("code for %s", u)
	}
}

// Spec: emulation-profiles / Sign-out of the active account
func TestAccountPickerSignOutActive(t *testing.T) {
	t.Parallel()
	e := newPickerEnv(t, true)
	b := e.twoAccounts()
	b.signOut("/logout")
	if e.liveSessions("carol") != 0 || e.liveSessions("alice") != 1 {
		t.Fatalf("sessions: alice %d carol %d", e.liveSessions("alice"), e.liveSessions("carol"))
	}
	if u := e.codeUser(b.code(webQuery)); u != "alice" {
		t.Fatalf("code for %s", u)
	}
}

func (e *env) liveSessions(user string) int {
	u := e.user(user)
	n := 0
	e.srv.sessions.each(func(_ string, s *Session) {
		if s.UserID == u.ID {
			n++
		}
	})
	return n
}
