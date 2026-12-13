package server

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// ---- SAML: nesting, size, ID and RelayState limits ----

// nestedXML is depth levels of nested elements.
func nestedXML(depth int) string {
	return strings.Repeat(`<Extra>`, depth) + strings.Repeat(`</Extra>`, depth)
}

// sloRequest is a LogoutRequest from the seeded SP for alice's session idx,
// with the given ID and extra child XML.
func sloRequest(id, idx, inner string) string {
	return `<samlp:LogoutRequest ` + samlNS + ` ID="` + id + `" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + idx + `</samlp:SessionIndex>` + inner + `</samlp:LogoutRequest>`
}

// pendingCount is the number of stored SAML requests.
func (e *env) pendingCount() int {
	n := 0
	e.srv.pending.each(func(string, *Pending) { n++ })
	return n
}

func TestSAMLLogoutNesting(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, idx := e.samlSignIn(spEntity)
	// The root plus 128 nested children: 129 levels.
	q := url.Values{"SAMLRequest": {deflateB64(sloRequest("_lr", idx, nestedXML(128)))}}
	res, body := e.browser().get("/saml/slo?" + q.Encode())
	// Spec: saml / Deeply nested request
	wantStatus(t, "129 levels", res, body, 400, "Invalid logout request")
	if !strings.Contains(body, "nested too deeply") {
		t.Fatalf("the page does not say why:\n%s", body)
	}
	if !b.holdsSession() {
		t.Fatal("the session ended")
	}
	// One level less is an ordinary request and ends the session.
	q = url.Values{"SAMLRequest": {deflateB64(sloRequest("_lr", idx, nestedXML(127)))}}
	res, _ = e.browser().get("/saml/slo?" + q.Encode())
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusSeeOther || b.holdsSession() {
		t.Fatalf("128 levels: %d, session kept: %v", res.StatusCode, b.holdsSession())
	}
}

// Not parallel: checks a wall-clock limit.
func TestSAMLLogoutLargeNestedFast(t *testing.T) {
	e := newEnv(t)
	depth := (256 << 10) / 7 // "<a></a>" is 7 bytes a level
	xml := strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth)
	q := url.Values{"SAMLRequest": {deflateB64(xml)}}
	start := time.Now()
	res, body := e.browser().get("/saml/slo?" + q.Encode())
	took := time.Since(start)
	// Spec: saml / Large nested request refused quickly
	wantStatus(t, "256 KiB nested", res, body, 400, "Invalid logout request")
	if took > time.Second {
		t.Fatalf("refusing took %v", took)
	}
}

func TestSAMLLogoutBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, idx := e.samlSignIn(spEntity)
	long := "_" + strings.Repeat("a", saml.MaxRequestID) // 257 bytes
	q := url.Values{"SAMLRequest": {deflateB64(sloRequest(long, idx, ""))}}
	res, body := e.browser().get("/saml/slo?" + q.Encode())
	// Spec: saml / LogoutRequest ID too long
	wantStatus(t, "257-byte ID", res, body, 400, "Invalid logout request")
	if !b.holdsSession() {
		t.Fatal("the session ended after a 257-byte ID")
	}
	q = url.Values{"SAMLRequest": {deflateB64(sloRequest("_lr", idx, ""))}, "RelayState": {strings.Repeat("r", maxRelayState+1)}}
	res, body = e.browser().get("/saml/slo?" + q.Encode())
	// Spec: saml / Logout RelayState too long
	wantStatus(t, "8193-byte RelayState", res, body, 400, "RelayState")
	res, body = e.browser().post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(sloRequest("_lr", idx, "")))},
		"RelayState": {strings.Repeat("r", maxRelayState+1)}})
	wantStatus(t, "8193-byte RelayState, POST", res, body, 400, "RelayState")
	if !b.holdsSession() {
		t.Fatal("the session ended after an oversized RelayState")
	}
}

func TestSOAPLogoutBounded(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, idx := e.samlSignIn(spEntity)
	env, _ := spSOAPRequest(t, spEntity, "alice@x.test", idx, nil, nil)
	// A valid envelope, padded with whitespace past 256 KiB.
	a := e.postSOAP(nil, env+strings.Repeat(" ", 300<<10))
	// Spec: saml / Oversized SOAP body
	if a.status != 500 || a.fault != "Client" || !strings.Contains(a.body, "too large") {
		t.Fatalf("oversized: %d %q\n%.400s", a.status, a.fault, a.body)
	}
	if !b.holdsSession() {
		t.Fatal("the session ended after an oversized body")
	}
	deep := strings.Replace(env, "</saml:Issuer>", "</saml:Issuer>"+nestedXML(126), 1) // Envelope, Body, LogoutRequest + 126
	a = e.postSOAP(nil, deep)
	// Spec: saml / Deeply nested SOAP body
	if a.status != 500 || a.fault != "Client" || !strings.Contains(a.body, "nested too deeply") {
		t.Fatalf("nested: %d %q\n%.400s", a.status, a.fault, a.body)
	}
	if !b.holdsSession() {
		t.Fatal("the session ended after a nested body")
	}
}

func TestSAMLRequestBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ok := "_" + strings.Repeat("a", saml.MaxRequestID-1)
	res, _ := e.browser().get(ssoURL(authnRequest(ok, "", ""), ""))
	// Spec: saml / ID at the limit
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/saml/resume") {
		t.Fatalf("256-byte ID: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	before := e.pendingCount()
	refused := func(what string, res *http.Response, body string) {
		t.Helper()
		wantStatus(t, what, res, body, 400, "")
		if n := e.pendingCount(); n != before {
			t.Fatalf("%s: %d requests stored, want %d", what, n, before)
		}
	}
	long := authnRequest(ok+"a", "", "")
	res, body := e.browser().get(ssoURL(long, ""))
	// Spec: saml / ID too long
	refused("257-byte ID, Redirect", res, body)
	if !strings.Contains(body, "Invalid SAML request") {
		t.Fatalf("257-byte ID: %s", body)
	}
	res, body = e.browser().post("/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(long))}})
	refused("257-byte ID, POST", res, body)

	tooLong := strings.Repeat("r", maxRelayState+1)
	res, body = e.browser().get(ssoURL(authnRequest("_r1", "", ""), tooLong))
	// Spec: saml / RelayState too long
	refused("8193-byte RelayState, Redirect", res, body)
	res, body = e.browser().post("/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(authnRequest("_r2", "", "")))}, "RelayState": {tooLong}})
	refused("8193-byte RelayState, POST", res, body)
	b, _ := e.signIn("alice", "alice-pass")
	before = e.pendingCount()
	res, body = b.get("/saml/idp-init?" + url.Values{"sp": {spEntity}, "RelayState": {tooLong}}.Encode())
	refused("8193-byte RelayState, IdP-initiated", res, body)

	// Over the 80 bytes of the bindings specification, but accepted and
	// returned unchanged.
	relay := strings.Repeat("s", 200)
	_, body = b.follow(b.get(ssoURL(authnRequest("_r3", "", ""), relay)))
	_, _, got := samlResponse(t, body)
	// Spec: saml / RelayState over 80 bytes
	if got != relay {
		t.Fatalf("RelayState %q, want the 200 bytes sent", got)
	}
}

// ---- account: changing a second factor needs a second factor ----

// passwordOnly signs alice in with her password through a client whose MFA
// policy is none, so the session's amr is pwd although she has factors.
func (e *env) passwordOnly() (*browser, string) {
	e.t.Helper()
	if _, err := e.srv.store.Client("nomfa"); err != nil {
		if err := e.srv.store.PutClient(&store.Client{ID: "nomfa", Secret: "s", RedirectURIs: []string{"http://nomfa.test/cb"}, MFA: store.MFANone}, true); err != nil {
			e.t.Fatal(err)
		}
	}
	q := url.Values{"client_id": {"nomfa"}, "redirect_uri": {"http://nomfa.test/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	b, flow := e.startLogin("/authorize?" + q.Encode())
	res, _ := b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	if loc := res.Header.Get("Location"); !strings.HasPrefix(loc, "http://nomfa.test/cb") {
		e.t.Fatalf("sign-in through nomfa: %d %s", res.StatusCode, loc)
	}
	_, body := b.get("/account")
	return b, match(e.t, reCSRF, body)
}

func (e *env) addPasskey(username, id string) {
	e.t.Helper()
	if _, err := e.srv.store.UpdateUser(e.user(username).ID, func(u *store.User) error {
		u.Passkeys = append(u.Passkeys, store.Passkey{ID: id, Name: "Test key", PublicKey: []byte{1}, Alg: -7, CreatedAt: time.Now().UTC()})
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func newMagicOTPEnv(t *testing.T) *env {
	return newEnvCfg(t, func(c *config.Config) { c.TestMode.MagicOTP = "424242" })
}

func TestAccountFactorChangeNeedsMFA(t *testing.T) {
	t.Parallel()
	e := newMagicOTPEnv(t)
	e.enableTOTP("alice")
	e.addPasskey("alice", "pk-1")
	unchanged := func(what string) {
		t.Helper()
		u := e.user("alice")
		if !u.TOTPEnabled || u.TOTPSecret != bobSeed || len(u.Passkeys) != 1 {
			t.Fatalf("%s: factors changed: totp=%v secret=%v passkeys=%d", what, u.TOTPEnabled, u.TOTPSecret == bobSeed, len(u.Passkeys))
		}
	}

	b, csrf := e.passwordOnly()
	b.get("/account/totp") // the setup page, which shows a new secret when allowed
	// Spec: web-ui / Single-factor session changes a factor
	res, _ := b.post("/account/totp", url.Values{"csrf": {csrf}, "code": {"424242"}})
	wantRedirect(t, "confirm a new secret", res, "/login/mfa")
	unchanged("confirm a new secret")
	res, _ = b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	wantRedirect(t, "remove the authenticator", res, "/login/mfa")
	unchanged("remove the authenticator")
	res, _ = b.post("/account/passkeys/pk-1/delete", url.Values{"csrf": {csrf}})
	wantRedirect(t, "remove the passkey", res, "/login/mfa")
	unchanged("remove the passkey")

	// Spec: web-ui / Single-factor session begins a passkey registration
	b, csrf = e.passwordOnly()
	st, out := b.postJSON("/account/passkeys/begin", nil, csrf)
	if st != http.StatusForbidden || out["redirect"] != "/login/mfa" {
		t.Fatalf("passkey begin: %d %v", st, out)
	}
	st, out = b.postJSON("/account/passkeys/finish", map[string]any{"credential": map[string]any{"id": "x"}}, csrf)
	if st == 200 {
		t.Fatalf("passkey finish: %d %v", st, out)
	}
	unchanged("passkey registration")

	// Spec: web-ui / Single-factor session opens the authenticator setup
	b, _ = e.passwordOnly()
	res, _ = b.get("/account/totp")
	wantRedirect(t, "open the setup", res, "/login/mfa")
	_, body := b.get("/login/mfa")
	res, _ = b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {"424242"}})
	wantRedirect(t, "after the step-up", res, "/account/totp")
	res, body = b.get("/account/totp")
	if res.StatusCode != 200 || !strings.Contains(body, "data-copy") {
		t.Fatalf("setup after the step-up: %d", res.StatusCode)
	}
	unchanged("opening the setup")

	// Spec: web-ui / Two-factor session changes a factor
	csrf = match(t, reCSRF, body)
	res, _ = b.post("/account/totp/disable", url.Values{"csrf": {csrf}})
	wantRedirect(t, "remove with two factors", res, "/account?msg=totp-off")
	if e.user("alice").TOTPEnabled {
		t.Fatal("the authenticator is still enabled")
	}
}

// Spec: web-ui / First second factor
func TestAccountFirstFactorWithoutStepUp(t *testing.T) {
	t.Parallel()
	e := newMagicOTPEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	res, _ := b.get("/account/totp")
	if res.StatusCode != 200 {
		t.Fatalf("setup page: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, _ = b.post("/account/totp", url.Values{"csrf": {csrf}, "code": {"424242"}})
	wantRedirect(t, "first authenticator", res, "/account?msg=totp-on")
	if !e.user("alice").TOTPEnabled {
		t.Fatal("the authenticator is not enabled")
	}
	st, out := b.postJSON("/account/passkeys/begin", nil, csrf)
	// Spec: web-ui / New factor counts for the session
	if st != 200 || out["challenge"] == nil {
		t.Fatalf("passkey begin after the first factor: %d %v", st, out)
	}
}

// ---- return path ----

func TestSafeReturnControlChars(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"/\t/evil.test/x", "/\r/evil.test/x", "/\n/evil.test/x", "/\x00/evil.test", "/a\x7f", "/\x1f/evil.test", "\t//evil.test"} {
		// Spec: sign-in / Return path with a control character
		if got := safeReturn(in); got != "/account" {
			t.Errorf("safeReturn(%q) = %q, want /account", in, got)
		}
	}
	if got := safeReturn("/account/totp?x=%09"); got != "/account/totp?x=%09" {
		t.Errorf("an encoded tab is not a control character: %q", got)
	}

	e := newEnv(t)
	b := e.browser()
	_, body := b.follow(b.get("/login?return=" + url.QueryEscape("/\t/evil.test/x")))
	res, _ := b.password(body, "alice", "alice-pass")
	// Spec: sign-in / Return path with a control character
	wantRedirect(t, "sign-in with a tab in the return path", res, "/account")
	// Spec: sign-in / Already signed in
	res, _ = b.get("/login?return=" + url.QueryEscape("/\n/evil.test/x"))
	wantRedirect(t, "signed in, line feed in the return path", res, "/account")
}
