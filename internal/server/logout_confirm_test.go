package server

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// IdPify's own /logout asks before it ends a session that the request
// does not name (openspec change logout-confirm).

// Spec: sessions-and-logout / Sign-out without a hint asks first
func TestLogoutAsksWithoutHint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	res, body := b.get("/logout")
	if res.StatusCode != 200 || !strings.Contains(body, `name="csrf"`) || !strings.Contains(body, "Sign out?") {
		t.Fatalf("bare GET /logout: %d\n%s", res.StatusCode, body)
	}
	if !b.signedIn() {
		t.Fatal("a bare GET /logout signed the browser out")
	}
	// Spec: sessions-and-logout / Sign-out without a valid CSRF token
	res, _ = b.post("/logout", url.Values{"csrf": {"wrong"}})
	if res.StatusCode != 200 || !b.signedIn() {
		t.Fatalf("POST /logout with a wrong token: %d, signed in %v", res.StatusCode, b.signedIn())
	}
	// Spec: sessions-and-logout / Sign-out with the session's CSRF token
	res, _ = b.post("/logout", url.Values{"csrf": {csrf}})
	if res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("confirmed sign-out: %d, signed in %v", res.StatusCode, b.signedIn())
	}
}

// Spec: sessions-and-logout / Sign-out with the session's ID token
func TestLogoutWithHint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	idt := e.redeemWeb(b.code(webQuery))["id_token"].(string)
	// An ID token of another session asks.
	other, _ := e.signIn("alice", "alice-pass")
	if res, _ := other.get("/logout?id_token_hint=" + idt); res.StatusCode != 200 || !other.signedIn() {
		t.Fatalf("hint of another session: %d, signed in %v", res.StatusCode, other.signedIn())
	}
	res, _ := b.get("/logout?id_token_hint=" + idt)
	if res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("sign-out with the session's ID token: %d, signed in %v", res.StatusCode, b.signedIn())
	}
}

// Spec: sessions-and-logout / Logout without a session (logout)
func TestLogoutWithoutSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res, body := e.browser().get("/logout")
	if res.StatusCode != 200 || strings.Contains(body, `name="csrf"`) {
		t.Fatalf("GET /logout without a session: %d\n%s", res.StatusCode, body)
	}
	// Spec: sessions-and-logout / Sign-out methods
	req, _ := http.NewRequest(http.MethodPut, e.ts.URL+"/logout", nil)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /logout: %d", r2.StatusCode)
	}
}

// Spec: sessions-and-logout / Provider sign-out paths unchanged
func TestLogoutProviderPathSignsOut(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	b, _ := e.signIn("alice", "alice-pass")
	if res, _ := b.get("/" + tenant + "/oauth2/v2.0/logout"); res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("Entra sign-out path: %d, signed in %v", res.StatusCode, b.signedIn())
	}
}

// Spec: web-ui / Sign-out button
func TestSignOutButtonSignsOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	_, body := b.get("/account")
	form := body[strings.Index(body, `action="/logout"`):]
	form = form[:strings.Index(form, "</form>")]
	csrf := match(t, regexp.MustCompile(`name="csrf" value="([^"]+)"`), form)
	if res, _ := b.post("/logout", url.Values{"csrf": {csrf}}); res.StatusCode >= 400 || b.signedIn() {
		t.Fatalf("the sign-out button: %d, signed in %v", res.StatusCode, b.signedIn())
	}
}

var (
	reConfirmForm  = regexp.MustCompile(`<form method="post" action="([^"]+)"`)
	reHiddenInputs = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
)

// signOut GETs path, IdPify's sign-out, and when the answer is the page
// that asks before signing out, answers it as the user would: it posts
// the page's form. It returns the last answer, as get does.
func (b *browser) signOut(path string) (*http.Response, string) {
	b.e.t.Helper()
	res, body := b.get(path)
	return b.confirmSignOut(res, body)
}

// signOutPost is signOut for a POST of form to /logout.
func (b *browser) signOutPost(form url.Values) (*http.Response, string) {
	b.e.t.Helper()
	res, body := b.post("/logout", form)
	return b.confirmSignOut(res, body)
}

// confirmSignOut posts the confirmation page's form when res is that page.
func (b *browser) confirmSignOut(res *http.Response, body string) (*http.Response, string) {
	b.e.t.Helper()
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="confirm" value="1"`) {
		return res, body
	}
	action := reConfirmForm.FindStringSubmatch(body)
	form := url.Values{}
	for _, m := range reHiddenInputs.FindAllStringSubmatch(body, -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	return b.post(html.UnescapeString(action[1]), form)
}
