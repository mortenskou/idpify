package server

import (
	"context"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// How pages are assembled from the design system in design-system/
// (openspec capability web-ui).

func TestDesignSystemStylesheets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	file := func(name string) string {
		t.Helper()
		data, err := os.ReadFile("../../design-system/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// withoutRemoteImports drops the lines that import from another host.
	withoutRemoteImports := func(css string) string {
		var out []string
		for _, line := range strings.SplitAfter(css, "\n") {
			if !regexp.MustCompile(`^\s*@import\s+url\(['"]?https?:`).MatchString(line) {
				out = append(out, line)
			}
		}
		return strings.Join(out, "")
	}

	// Spec: web-ui / Stylesheets served
	for name, want := range map[string]string{"tokens.css": file("tokens.css"), "components.css": withoutRemoteImports(file("components.css"))} {
		res, body := b.get("/static/ds/" + name)
		if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") {
			t.Fatalf("%s: %d %q", name, res.StatusCode, res.Header.Get("Content-Type"))
		}
		if body != want {
			t.Errorf("%s differs from the file in design-system/ (%d bytes served, %d expected)", name, len(body), len(want))
		}
	}
	if file("tokens.css") != withoutRemoteImports(file("tokens.css")) {
		t.Error("tokens.css has a remote import, so it cannot be served byte for byte")
	}

	// Spec: web-ui / Remote import removed
	_, body := b.get("/static/ds/components.css")
	if strings.Contains(body, "@import") || strings.Contains(body, "://") {
		t.Error("served components.css still imports or names another host")
	}
	if !strings.Contains(body, ".ma-btn") {
		t.Error("served components.css has lost its components")
	}

	// Spec: web-ui / Other design-system files
	for _, name := range []string{"components.js", "tokens.json", "README.md", "CLAUDE.md", "embed.go", "components.d.ts"} {
		if res, _ := b.get("/static/ds/" + name); res.StatusCode != 404 {
			t.Errorf("/static/ds/%s: %d, want 404", name, res.StatusCode)
		}
	}
}

// uiPages returns the HTML of every page, rendered through the real
// handlers with enough data that every form is on it.
type uiPages struct {
	all      map[string]string // every page by name
	signedIn []string          // names of the pages with the navigation shell
	admin    map[string]string // admin section path -> page name
}

func collectPages(t *testing.T) (*env, *uiPages) {
	t.Helper()
	e := newEnvCfg(t, withDeviceClient(func(c *config.ClientSeed) { c.Consent = true }))
	p := &uiPages{all: map[string]string{}, admin: map[string]string{}}
	add := func(name, body string, status int, signedIn bool) {
		t.Helper()
		if status >= 500 || body == "" {
			t.Fatalf("page %s: status %d", name, status)
		}
		if _, dup := p.all[name]; dup {
			t.Fatalf("page %s collected twice", name)
		}
		p.all[name] = body
		if signedIn {
			p.signedIn = append(p.signedIn, name)
		}
	}

	// Before sign-in.
	b := e.browser()
	res, body := b.follow(b.get("/login"))
	add("login", body, res.StatusCode, false)
	res, body = b.follow(b.password(body, "bob", "bob-pass"))
	add("mfa", body, res.StatusCode, false)
	b = e.browser()
	_, body = b.follow(b.get("/authorize?" + spaQuery().Encode()))
	res, body = b.follow(b.password(body, "alice", "alice-pass"))
	add("enroll", body, res.StatusCode, false)
	// The second step offering the password, after a passkey that did not
	// verify the user (its own server, so alice keeps no passkey here).
	e2 := newEnv(t)
	b2, _, to := e2.passkeyStep(e2.keyWithoutUV(), "/authorize?"+with(webQuery, "acr_values", "mfa").Encode())
	res, body = b2.follow(b2.get(to))
	if !strings.Contains(body, `name="password"`) {
		t.Fatalf("second step without the password: %d", res.StatusCode)
	}
	add("mfa_password", body, res.StatusCode, false)
	res, body = e.browser().get("/login/mfa")
	add("error", body, res.StatusCode, false)
	b = e.browser()
	res, body = b.follow(b.signOut("/logout"))
	add("logged_out", body, res.StatusCode, false)
	// Signed out with an app that did not confirm the back-channel logout.
	bcl := newBCLApp(t)
	bcl.set(func(a *bclApp) { a.status = 500 })
	webClient, _ := e.srv.store.Client("web")
	webClient.BackchannelLogoutURI, webClient.BackchannelLogoutSessionRequired = bcl.uri(), true
	if err := e.srv.store.PutClient(webClient, false); err != nil {
		t.Fatal(err)
	}
	b, _ = e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body = b.signOut("/logout")
	add("logged_out_apps", body, res.StatusCode, false)
	// Signed out with a front-channel app, before going back to it.
	webClient.FrontchannelLogoutURI, webClient.FrontchannelLogoutSessionRequired = "http://app.test/fcl", true
	if err := e.srv.store.PutClient(webClient, false); err != nil {
		t.Fatal(err)
	}
	b, _ = e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, body = b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://app.test/"}}.Encode())
	add("logout_frames", body, res.StatusCode, false)
	webClient.FrontchannelLogoutURI = ""
	if err := e.srv.store.PutClient(webClient, false); err != nil {
		t.Fatal(err)
	}
	b = e.browser()
	_, body = b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "form_post").Encode()))
	res, body = b.follow(b.password(body, "alice", "alice-pass"))
	add("form_post", body, res.StatusCode, false)
	// The Auth0 profile's web-message page, with a state that needs
	// escaping.
	wm := newWebMessage(t, nil)
	b = wm.browser()
	_, body = b.follow(b.get("/authorize?" + with(wmQuery(`s1"><script>x</script>`)).Encode()))
	res, body = b.follow(b.password(body, "alice", "alice-pass"))
	if !isWebMessage(body) || strings.Contains(body, "<script>x") {
		t.Fatalf("web-message page with a state to escape:\n%s", body)
	}
	add("web_message", body, res.StatusCode, false)

	// The device flow: the code form, a wrong code, the confirmation with
	// the scopes to agree to, and both answers.
	b = e.browser()
	res, body = b.get("/device")
	add("device_code", body, res.StatusCode, false)
	res, body = b.post("/device", url.Values{"user_code": {"BBBB-BBBB"}})
	add("device_code_error", body, res.StatusCode, false)
	for _, answer := range []string{"allow", "deny"} {
		db, page, csrf := e.toConfirmation(e.deviceCode("openid profile email offline_access")["user_code"].(string))
		if answer == "allow" {
			add("device_confirm", page, 200, false)
		}
		res, body = db.confirmDevice(page, csrf, answer)
		add("device_"+answer, body, res.StatusCode, false)
	}

	// An ordinary user with both second factors, so every form is shown.
	al, alcsrf := e.signIn("alice", "alice-pass")
	al.addPasskey(alcsrf, "alice-key")
	e.enableTOTP("alice")
	// The consent page, and an app on the account page that alice allowed.
	web, _ := e.srv.store.Client("web")
	web.Consent = true
	if err := e.srv.store.PutClient(web, false); err != nil {
		t.Fatal(err)
	}
	body, _ = al.consentPage(webScopes("openid profile email groups offline_access"))
	add("consent", body, 200, false)
	e.agree("alice", "web", "openid", "email")
	res, body = al.get("/account")
	add("account", body, res.StatusCode, true)

	// CIBA, in a server of its own so the other pages show the navigation
	// without it: the sign-in requests, empty and with one; the review page
	// without and with scopes to agree to; both answers.
	ce := newEnvCfg(t, withCIBA)
	cb, _ := ce.signIn("alice", "alice-pass")
	res, body = cb.get("/account/sign-in-requests")
	add("sign_in_requests_empty", body, res.StatusCode, true)
	ce.cibaStart("openid", "binding_message", "Order 4711")
	res, body = cb.get("/account/sign-in-requests")
	add("sign_in_requests", body, res.StatusCode, true)
	res, body = cb.review()
	add("ciba_review", body, res.StatusCode, true)
	res, body = cb.answerCIBA(match(t, reReviewForm, body), match(t, reCSRF, body), "allow")
	add("ciba_allowed", body, res.StatusCode, true)
	bank, _ := ce.srv.store.Client("bank")
	bank.Consent = true
	if err := ce.srv.store.PutClient(bank, false); err != nil {
		t.Fatal(err)
	}
	ce.cibaStart("openid profile email offline_access", "binding_message", "Transfer 120.00 EUR to account …4711")
	res, body = cb.review()
	add("ciba_review_consent", body, res.StatusCode, true)
	res, body = cb.answerCIBA(match(t, reReviewForm, body), match(t, reCSRF, body), "deny")
	add("ciba_denied", body, res.StatusCode, true)

	// The overview under the Google and Firebase profiles, with their rows.
	for name, block := range map[string]string{"admin_dashboard_google": googleBlock, "admin_dashboard_firebase": firebaseBlock, "admin_dashboard_keycloak": keycloakBlock} {
		pb, _ := newEnvJSON(t, block, nil).signIn("admin", "admin-pass")
		res, body = pb.get("/admin")
		add(name, body, res.StatusCode, true)
	}

	// The account picker under the Entra profile, with two accounts.
	pe := newPickerEnv(t, false)
	pkb := pe.twoAccounts()
	res, body = pkb.follow(pkb.get("/authorize?" + webQuery.Encode()))
	add("account_picker", body, res.StatusCode, false)
	res, body = pkb.signOut("/logout")
	add("sign_out_picker", body, res.StatusCode, false)
	// A signed-out account on the picker.
	sob, _ := pe.signIn("dave", "dave-pass")
	sob.signOut("/logout")
	res, body = sob.follow(sob.get("/authorize?" + webQuery.Encode()))
	add("account_picker_signed_out", body, res.StatusCode, false)

	// IdPify's own sign-out confirmation.
	lb, _ := newEnv(t).signIn("alice", "alice-pass")
	res, body = lb.get("/logout")
	add("logout_confirm", body, res.StatusCode, false)

	// Keycloak's sign-out confirmation.
	kb, _ := newKeycloak(t, keycloakBlock, nil).signIn("alice", "alice-pass")
	res, body = kb.get(kcOIDC + "/logout?client_id=web")
	add("logout_confirm_keycloak", body, res.StatusCode, false)

	// Apple's email choice on the first authorization.
	ap := newApple(t, "", nil)
	abr, _ := ap.signIn("alice", "alice-pass")
	res, body = abr.follow(abr.get("/auth/authorize?" + appleQuery("email", "form_post").Encode()))
	add("apple_email", body, res.StatusCode, false)

	// The overview with a rotation schedule, after a rotation, so the card
	// shows the next rotation and the retirement.
	re := newEnvCfg(t, withRotation(24*time.Hour, 2*time.Hour))
	re.keysCall("rotate")
	rb, _ := re.signIn("admin", "admin-pass")
	res, body = rb.get("/admin")
	add("admin_dashboard_rotation", body, res.StatusCode, true)

	// An administrator.
	a, _ := e.signIn("admin", "admin-pass")
	res, body = a.get("/account/totp")
	add("totp_setup", body, res.StatusCode, true)
	res, body = a.get("/admin/users/no-such-user")
	add("error_signed_in", body, res.StatusCode, false) // error pages have no navigation
	alice := e.user("alice")
	// A client that registered itself, so the list and its page show the badge.
	if err := e.srv.store.PutClient(&store.Client{ID: "registered-app", Name: "Registered app", Secret: "s",
		RedirectURIs: []string{"http://reg.test/cb"}, MFA: store.MFAOptional,
		Registration: &store.Registration{TokenSHA256: "x", AuthMethod: authBasic, GrantTypes: []string{"authorization_code"}}}, true); err != nil {
		t.Fatal(err)
	}
	// A client with a fault of a profile the server does not run, so its
	// page shows the warning.
	if err := e.srv.store.PutClient(&store.Client{ID: "profile-fault", Secret: "s", RedirectURIs: []string{"http://pf.test/cb"},
		MFA: store.MFAOptional, Fault: faultCognitoWrongTokenUse}, true); err != nil {
		t.Fatal(err)
	}
	// A provisioning target whose app refused a request, and a user page
	// that says so.
	scim := newFakeSCIM(t)
	scim.answer("POST /Users", scimAnswer{status: 400, body: `{"detail":"email required"}`})
	if err := e.srv.store.PutTarget(&store.ProvisioningTarget{ID: "app", Name: "The app", BaseURL: scim.base, Token: "s3cret",
		Deprovision: "disable", PatchStyle: "standard"}, true); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.store.PutTarget(&store.ProvisioningTarget{ID: "quiet", BaseURL: scim.base, Disabled: true}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.provisionOnDemand(context.Background(), "app", "alice"); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"admin_provisioning": "/admin/provisioning", "admin_target_new": "/admin/provisioning/new",
		"admin_target": "/admin/provisioning/app", "admin_target_empty": "/admin/provisioning/quiet",
		"admin_user_provisioning_failed": "/admin/users/" + alice.ID + "?msg=saved-provisioning-failed&failed=app",
		"admin_client_registered":        "/admin/clients/registered-app",
		"admin_client_profile_fault":     "/admin/clients/profile-fault",
		"admin_account":                  "/account", "admin_dashboard": "/admin", "admin_users": "/admin/users", "admin_user_new": "/admin/users/new",
		"admin_user": "/admin/users/" + alice.ID, "admin_clients": "/admin/clients", "admin_client_new": "/admin/clients/new",
		"admin_client": "/admin/clients/web", "admin_sps": "/admin/sps", "admin_sp_new": "/admin/sps/new",
		"admin_sp": "/admin/sps/" + store.SPKey(spEntity), "admin_sessions": "/admin/sessions",
		"admin_sessions_unconfirmed":              "/admin/sessions?msg=revoked-unconfirmed",
		"admin_user_sessions_revoked":             "/admin/users/" + alice.ID + "?msg=sessions-revoked&sessions=2&refresh=1&access=0",
		"admin_user_sessions_revoked_unconfirmed": "/admin/users/" + alice.ID + "?msg=sessions-revoked-unconfirmed&sessions=1&refresh=0&access=0",
		"admin_user_managed":                      "/admin/users/" + e.user("admin").ID,
		"admin_outages_empty":                     "/admin/outages", "admin_outage_new": "/admin/outages/new",
		"admin_rate_limits_empty": "/admin/rate-limits", "admin_rate_limit_new": "/admin/rate-limits/new",
		"admin_export":       "/admin/export",
		"admin_users_import": "/admin/users/import", "admin_users_generate": "/admin/users/generate", "admin_users_created": "/admin/users?msg=users-created&n=3",
		"admin_snapshots_empty": "/admin/snapshots", "admin_snapshot_new": "/admin/snapshots/new", "admin_snapshot_upload": "/admin/snapshots/upload",
	} {
		res, body = a.get(path)
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		add(name, body, res.StatusCode, true)
	}
	// With an outage of every kind of detail.
	for _, o := range []config.Outage{
		{Endpoints: []string{"token", "userinfo"}, Mode: config.OutageStatus, Status: 503, RetryAfter: intp(30), ClientID: "web", Count: intp(3)},
		{Endpoints: []string{"discovery"}, Mode: config.OutageDelay, DelayMS: 2500},
	} {
		if _, err := e.srv.addOutage(o); err != nil {
			t.Fatal(err)
		}
	}
	res, body = a.get("/admin/outages")
	add("admin_outages", body, res.StatusCode, true)
	// With a rate limit per client and one for a client.
	for _, r := range []config.RateLimit{
		{Endpoints: []string{"token", "userinfo"}, Limit: 60, Window: config.Duration{Duration: time.Minute}},
		{Endpoints: []string{"jwks"}, Limit: 5, Window: config.Duration{Duration: 90 * time.Second}, ClientID: "web"},
	} {
		if _, err := e.srv.addRateLimit(r); err != nil {
			t.Fatal(err)
		}
	}
	res, body = a.get("/admin/rate-limits")
	add("admin_rate_limits", body, res.StatusCode, true)
	// A snapshot with sessions, and one without.
	for _, sessions := range []bool{true, false} {
		if _, err := e.srv.saveSnapshot("snapshot-"+strconv.FormatBool(sessions), sessions); err != nil {
			t.Fatal(err)
		}
	}
	res, body = a.get("/admin/snapshots")
	add("admin_snapshots", body, res.StatusCode, true)
	// A locked account.
	e.srv.lockout.m = map[string]*lockEntry{alice.ID: {failures: 5, until: e.srv.now().Add(time.Minute)}}
	res, body = a.get("/admin/users/" + alice.ID)
	add("admin_user_locked", body, res.StatusCode, true)
	p.admin = map[string]string{"/admin/outages": "admin_outages", "/admin/rate-limits": "admin_rate_limits", "/account": "admin_account", "/admin": "admin_dashboard", "/admin/users": "admin_users",
		"/admin/clients": "admin_clients", "/admin/sps": "admin_sps", "/admin/provisioning": "admin_provisioning", "/admin/sessions": "admin_sessions", "/admin/export": "admin_export", "/admin/snapshots": "admin_snapshots"}
	return e, p
}

var (
	reStylesheet = regexp.MustCompile(`<link rel="stylesheet" href="([^"]+)">`)
	reLoaded     = regexp.MustCompile(`<(?:link|script|img)\b[^>]*\b(?:href|src)="([^"]*)"`)
	reScriptTag  = regexp.MustCompile(`<script\b[^>]*>`)
	reClassAttr  = regexp.MustCompile(`\bclass="([^"]*)"`)
	reFormTag    = regexp.MustCompile(`<form\b[^>]*?\saction="([^"]+)"[^>]*>`) // not data-confirm-action
	reNavItem    = regexp.MustCompile(`<a class="ma-nav-item( is-active)?" href="([^"]+)"( aria-current="page")?`)
)

func TestWebUI(t *testing.T) {
	t.Parallel()
	e, p := collectPages(t)
	b := e.browser()
	asset := func(path string) string {
		t.Helper()
		res, body := b.get(path)
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		return body
	}
	each := func(t *testing.T, check func(t *testing.T, name, body string)) {
		t.Helper()
		if len(p.all) < 20 {
			t.Fatalf("only %d pages collected", len(p.all))
		}
		for name, body := range p.all {
			check(t, name, body)
		}
	}

	t.Run("stylesheets", func(t *testing.T) {
		// Spec: web-ui / Stylesheet order
		each(t, func(t *testing.T, name, body string) {
			var got []string
			for _, m := range reStylesheet.FindAllStringSubmatch(body, -1) {
				got = append(got, m[1])
			}
			if strings.Join(got, " ") != "/static/ds/tokens.css /static/ds/components.css /static/app.css" {
				t.Errorf("%s: stylesheets %v", name, got)
			}
		})
	})

	t.Run("nothing from another host", func(t *testing.T) {
		// Spec: web-ui / Nothing from another host
		each(t, func(t *testing.T, name, body string) {
			for _, m := range reLoaded.FindAllStringSubmatch(body, -1) {
				if !strings.HasPrefix(m[1], "/") || strings.HasPrefix(m[1], "//") {
					t.Errorf("%s loads %q", name, m[1])
				}
			}
		})
		for _, path := range []string{"/static/ds/tokens.css", "/static/ds/components.css", "/static/app.css", "/static/app.js", "/static/theme.js"} {
			if body := asset(path); strings.Contains(body, "@import") || strings.Contains(body, "://") || regexp.MustCompile(`url\(\s*['"]?//`).MatchString(body) {
				t.Errorf("%s imports or names another host", path)
			}
		}
	})

	t.Run("no inline code", func(t *testing.T) {
		// Spec: web-ui / No inline code on any page
		reEvent := regexp.MustCompile(`\son[a-z]+="`)
		each(t, func(t *testing.T, name, body string) {
			if strings.Contains(body, ` style="`) || strings.Contains(body, "<style") || reEvent.MatchString(body) {
				t.Errorf("%s has an inline style or event handler", name)
			}
			for _, tag := range reScriptTag.FindAllString(body, -1) {
				if !strings.Contains(tag, ` src="/static/`) {
					t.Errorf("%s has an inline script: %s", name, tag)
				}
			}
		})
	})

	t.Run("components", func(t *testing.T) {
		// Spec: web-ui / Component classes
		for name, wants := range map[string][]string{
			"login":       {`class="ma-field"`, `class="ma-label"`, `class="ma-input"`, `class="ma-btn ma-btn--lg ma-btn--primary`},
			"account":     {`class="ma-card"`, `class="ma-card-title"`, `class="ma-badge`},
			"admin_users": {`class="ma-table"`, `class="ma-table-wrap"`, `class="ma-page-header"`, `class="ma-btn ma-btn--primary"`},
			"error":       {`class="ma-alert ma-alert--danger" role="alert"`},
		} {
			for _, want := range wants {
				if !strings.Contains(p.all[name], want) {
					t.Errorf("%s has no %s", name, want)
				}
			}
		}

		// Spec: web-ui / Old classes are gone
		old := map[string]bool{"btn": true, "notice": true, "tag": true, "card": true, "tablewrap": true, "primary": true, "danger": true, "ghost": true, "stack": true}
		each(t, func(t *testing.T, name, body string) {
			for _, m := range reClassAttr.FindAllStringSubmatch(body, -1) {
				for _, c := range strings.Fields(m[1]) {
					if old[c] {
						t.Errorf("%s still uses class %q (in %q)", name, c, m[1])
					}
				}
			}
		})

		// Spec: web-ui / One primary button
		each(t, func(t *testing.T, name, body string) {
			if n := strings.Count(body, "ma-btn--primary"); n > 1 {
				t.Errorf("%s has %d primary buttons", name, n)
			}
		})
		for _, name := range []string{"login", "mfa", "mfa_password", "enroll", "totp_setup", "device_code", "device_confirm", "admin_users", "admin_user", "admin_client_new", "admin_sp",
			"admin_provisioning", "admin_target_new", "admin_target"} {
			if strings.Count(p.all[name], "ma-btn--primary") != 1 {
				t.Errorf("%s has no primary button", name)
			}
		}
	})

	t.Run("application styles", func(t *testing.T) {
		// Spec: web-ui / Application styles use tokens only
		css := asset("/static/app.css")
		if m := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?)\(`).FindAllString(css, -1); len(m) > 0 {
			t.Errorf("app.css has colour literals: %v", m)
		}
		for _, m := range regexp.MustCompile(`font(?:-family)?:\s*([^;}]+)`).FindAllStringSubmatch(css, -1) {
			if v := strings.TrimSpace(m[1]); v != "inherit" && v != "var(--font-sans)" && v != "var(--font-mono)" {
				t.Errorf("app.css names a font: %q", v)
			}
		}
		if !strings.Contains(css, "var(--space-") || !strings.Contains(css, "var(--surface-") {
			t.Error("app.css does not use the design tokens")
		}
	})

	t.Run("navigation", func(t *testing.T) {
		// Spec: web-ui / Administrator (pages)
		for path, name := range p.admin {
			var listed, active []string
			for _, m := range reNavItem.FindAllStringSubmatch(p.all[name], -1) {
				listed = append(listed, m[2])
				if (m[1] != "") != (m[3] != "") {
					t.Errorf("%s: item %s has only one of is-active and aria-current", name, m[2])
				}
				if m[1] != "" {
					active = append(active, m[2])
				}
			}
			if strings.Join(listed, " ") != "/account /admin /admin/users /admin/clients /admin/sps /admin/provisioning /admin/outages /admin/rate-limits /admin/sessions /admin/export /admin/snapshots" {
				t.Errorf("%s: sidebar lists %v", name, listed)
			}
			if len(active) != 1 || active[0] != path {
				t.Errorf("%s: active items %v, want only %s", name, active, path)
			}
		}
		for _, name := range p.signedIn {
			body := p.all[name]
			if !strings.Contains(body, `class="ma-sidebar"`) || !strings.Contains(body, `class="ma-sidebar-mark"`) || !strings.Contains(body, `action="/logout"`) {
				t.Errorf("%s has no sidebar with the mark and a sign-out button", name)
			}
			if n := strings.Count(body, "<h1"); n != 1 {
				t.Errorf("%s has %d h1 elements", name, n)
			}
		}

		// Spec: web-ui / Ordinary user
		var listed []string
		for _, m := range reNavItem.FindAllStringSubmatch(p.all["account"], -1) {
			listed = append(listed, m[2])
		}
		if strings.Join(listed, " ") != "/account" || strings.Contains(p.all["account"], `href="/admin`) {
			t.Errorf("an ordinary user's sidebar lists %v, or the page links to /admin", listed)
		}

		// Spec: web-ui / Before sign-in
		for _, name := range []string{"login", "mfa", "enroll", "error", "logged_out", "form_post", "web_message", "consent",
			"device_code", "device_code_error", "device_confirm", "device_allow", "device_deny"} {
			if strings.Contains(p.all[name], `class="ma-sidebar"`) || strings.Contains(p.all[name], `action="/logout"`) {
				t.Errorf("%s has a sidebar or a sign-out button", name)
			}
		}
	})

	t.Run("destructive actions", func(t *testing.T) {
		// Spec: web-ui / Confirmation on every destructive form
		reDestructive := regexp.MustCompile(`/(delete|revoke|revoke-sessions|sign-out-everywhere|disable|reset-mfa|rotate)$`)
		seen := map[string]bool{}
		each(t, func(t *testing.T, name, body string) {
			for _, m := range reFormTag.FindAllStringSubmatch(body, -1) {
				kind := reDestructive.FindString(m[1])
				if kind == "" {
					continue
				}
				seen[regexp.MustCompile(`/[^/]+/[^/]+`).FindString(m[1])+" … "+kind] = true
				for _, attr := range []string{"data-confirm", "data-confirm-text", "data-confirm-action"} {
					if !regexp.MustCompile(`\b` + attr + `="[^"]+"`).MatchString(m[0]) {
						t.Errorf("%s: form %s has no %s", name, m[1], attr)
					}
				}
			}
		})
		// Every kind of destructive form was on a page that was inspected.
		if len(seen) < 8 {
			t.Errorf("only %d kinds of destructive form were inspected: %v", len(seen), seen)
		}

		// Spec: web-ui / No danger button as the first click
		each(t, func(t *testing.T, name, body string) {
			if strings.Contains(body, "ma-btn--danger") {
				t.Errorf("%s has a danger button on the page", name)
			}
		})

		// Spec: web-ui / No native dialogs
		if m := regexp.MustCompile(`\b(confirm|alert|prompt)\(`).FindAllString(asset("/static/app.js"), -1); len(m) > 0 {
			t.Errorf("app.js uses the browser's own dialogs: %v", m)
		}
	})

	t.Run("revoke all sessions", func(t *testing.T) {
		// Spec: web-ui / The action asks first (admin users)
		for name, id := range map[string]string{"admin_user": e.user("alice").ID, "admin_user_sessions_revoked": e.user("alice").ID,
			"admin_user_sessions_revoked_unconfirmed": e.user("alice").ID, "admin_user_managed": e.user("admin").ID} {
			wantConfirmedForm(t, name, p.all[name], "/admin/users/"+id+"/revoke-sessions", "Revoke all sessions")
			if n := strings.Count(p.all[name], "ma-btn--primary"); n != 1 {
				t.Errorf("%s has %d primary buttons", name, n)
			}
		}
		if !strings.Contains(p.all["admin_user_sessions_revoked"], "Ended 2 sessions, revoked 1 refresh token and 0 access tokens.") {
			t.Error("the user page does not show the counts")
		}
		if !strings.Contains(p.all["admin_user_sessions_revoked_unconfirmed"], "did not confirm the logout") {
			t.Error("the user page does not warn about an unconfirmed logout")
		}
	})

	t.Run("sign out everywhere", func(t *testing.T) {
		// Spec: web-ui / The action asks first (account)
		for _, name := range []string{"account", "admin_account"} {
			body := p.all[name]
			wantConfirmedForm(t, name, body, "/account/sign-out-everywhere", "Sign out everywhere")
			card := strings.Index(body, "Your sessions")
			form := strings.Index(body, `action="/account/sign-out-everywhere"`)
			if card < 0 || form < card || strings.Contains(body[card:max(form, card)], `class="ma-card"`) {
				t.Errorf("%s: the form is not in the \"Your sessions\" card", name)
			}
		}
	})

	t.Run("themes", func(t *testing.T) {
		// Spec: web-ui / Theme script first
		asset("/static/theme.js")
		each(t, func(t *testing.T, name, body string) {
			script, sheet := strings.Index(body, `<script src="/static/theme.js"></script>`), strings.Index(body, `<link rel="stylesheet"`)
			if script < 0 || sheet < 0 || script > sheet {
				t.Errorf("%s does not load theme.js, undeferred, before its stylesheets", name)
			}
		})

		// Spec: web-ui / Light without script
		each(t, func(t *testing.T, name, body string) {
			if !strings.Contains(body, `<html lang="en">`) || strings.Contains(body, "data-theme=") {
				t.Errorf("%s sets a theme in the served HTML", name)
			}
		})

		// Spec: web-ui / Theme button
		reToggle := regexp.MustCompile(`<button\b[^>]*\bdata-theme-toggle\b[^>]*>`)
		for _, name := range p.signedIn {
			if tag := reToggle.FindString(p.all[name]); !strings.Contains(tag, `aria-label="`) {
				t.Errorf("%s has no labelled theme button", name)
			}
		}
	})
}

func TestFavicon(t *testing.T) {
	t.Parallel()
	e, p := collectPages(t)
	for name, body := range p.all {
		if !strings.Contains(body, `<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">`) {
			t.Errorf("%s does not link the icon", name)
		}
	}
	// Browsers also ask for /favicon.ico on their own, for example for JSON
	// responses; that must not be a 404 either.
	for _, path := range []string{"/static/favicon.svg", "/favicon.ico"} {
		res, body := e.browser().get(path)
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(body, "<svg") {
			t.Errorf("%s: %d %q", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
}

// wantConfirmedForm fails unless body has a form posting to action whose tag
// carries data-confirm, data-confirm-text and data-confirm-action, with a
// secondary button labelled label.
func wantConfirmedForm(t *testing.T, name, body, action, label string) {
	t.Helper()
	i := strings.Index(body, `action="`+action+`"`)
	if i < 0 {
		t.Errorf("%s has no form posting to %s", name, action)
		return
	}
	start := strings.LastIndex(body[:i], "<form")
	end := strings.Index(body[i:], "</form>")
	if start < 0 || end < 0 {
		t.Errorf("%s: no form around %s", name, action)
		return
	}
	form := body[start : i+end]
	tag := form[:strings.Index(form, ">")+1]
	for _, attr := range []string{"data-confirm", "data-confirm-text", "data-confirm-action"} {
		if !regexp.MustCompile(`\b` + attr + `="[^"]+"`).MatchString(tag) {
			t.Errorf("%s: form %s has no %s", name, action, attr)
		}
	}
	btn := regexp.MustCompile(`<button\b[^>]*class="([^"]*)"[^>]*>([^<]*(?:<[^/][^<]*)*)</button>`).FindStringSubmatch(form)
	if btn == nil || !strings.Contains(btn[1], "ma-btn--secondary") || strings.Contains(btn[1], "ma-btn--danger") || !strings.Contains(btn[2], label) {
		t.Errorf("%s: form %s has no secondary %q button: %v", name, action, label, btn)
	}
}
