package server

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// The admin section for provisioning targets (openspec change
// scim-provisioning, capability admin-provisioning).

// targetForm is a complete target form.
func (s *scimEnv) targetForm(id string, kv ...string) url.Values {
	v := url.Values{"csrf": {s.csrf}, "id": {id}, "name": {"App " + id}, "enabled": {"on"}, "base_url": {s.f.base},
		"deprovision": {"disable"}, "patch_style": {"standard"}, "fault": {""}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			v.Del(kv[i])
		} else {
			v.Set(kv[i], kv[i+1])
		}
	}
	return v
}

// Spec: provisioning / Target created
func TestAdminProvisioningTargetCreated(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, func(c *config.Config) { c.Provisioning = nil })
	res, _ := s.a.post("/admin/provisioning/new", s.targetForm("app", "base_url", "http://app.test/scim/v2/", "token", "s3cret",
		"provision_groups", "on", "scope_groups", "app-users, admins", "patch_style", "entra", "deprovision", "delete", "fault", "no_token"))
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin/provisioning/app?msg=created" {
		t.Fatalf("create %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	tg, err := s.srv.store.Target("app")
	if err != nil || tg.BaseURL != "http://app.test/scim/v2" || tg.Token != "s3cret" || !tg.ProvisionGroups || tg.Disabled ||
		strings.Join(tg.ScopeGroups, ",") != "app-users,admins" || tg.PatchStyle != "entra" || tg.Deprovision != "delete" || tg.Fault != "no_token" || tg.Name != "App app" {
		t.Fatalf("stored %+v %v", tg, err)
	}
	_, body := s.a.get("/admin/provisioning")
	if !strings.Contains(body, `href="/admin/provisioning/app"`) || !strings.Contains(body, "App app") {
		t.Fatalf("list:\n%s", body)
	}
	if res, body := s.a.get("/admin/provisioning/app?msg=created"); res.StatusCode != 200 || !strings.Contains(body, "Created.") {
		t.Fatalf("target page %d", res.StatusCode)
	}
	// Saving the target sends nothing.
	wantLines(t, f)
}

// Spec: provisioning / Invalid target (admin)
func TestAdminProvisioningInvalidTarget(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	for name, c := range map[string]struct {
		form url.Values
		want string
	}{
		"ftp":    {s.targetForm("other", "base_url", "ftp://app.test/scim"), "Base URL"},
		"query":  {s.targetForm("other", "base_url", "http://app.test/scim?x=1"), "Base URL"},
		"taken":  {s.targetForm("app"), "already exists"},
		"blank":  {s.targetForm(" "), "ID"},
		"style":  {s.targetForm("other", "patch_style", "okta"), "PATCH style"},
		"deprov": {s.targetForm("other", "deprovision", "remove"), "Deprovisioning"},
		"fault":  {s.targetForm("other", "fault", "slow"), "Fault"},
	} {
		res, body := s.a.post("/admin/provisioning/new", c.form)
		if res.StatusCode != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d, no %q in the page", name, res.StatusCode, c.want)
		}
	}
	if n := len(s.srv.store.Targets()); n != 1 {
		t.Fatalf("%d targets", n)
	}
	// An invalid edit changes nothing either.
	res, _ := s.a.post("/admin/provisioning/app", s.targetForm("app", "base_url", "/scim"))
	if tg, _ := s.srv.store.Target("app"); res.StatusCode != 400 || tg.BaseURL != f.base {
		t.Fatalf("invalid edit %d %+v", res.StatusCode, tg)
	}
}

// Spec: provisioning / Switched off in the UI
func TestAdminProvisioningSwitchedOff(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	if res, _ := s.a.post("/admin/provisioning/app", s.targetForm("app", "enabled", "")); res.StatusCode != 303 {
		t.Fatalf("save %d", res.StatusCode)
	}
	_, body := s.a.get("/admin/provisioning")
	if !strings.Contains(body, "Switched off") {
		t.Fatalf("list:\n%s", body)
	}
	s.createUser("alice", nil)
	wantLines(t, f)
	// The target page refuses a sync of a switched-off target.
	res, _ := s.a.post("/admin/provisioning/app/sync", url.Values{"csrf": {s.csrf}})
	_, body = s.a.follow(res, "")
	if !strings.Contains(body, "switched off") {
		t.Fatalf("sync of a switched-off target:\n%s", body)
	}
	wantLines(t, f)
}

// Spec: provisioning / Unknown target
func TestAdminProvisioningUnknownTarget(t *testing.T) {
	t.Parallel()
	s := newSCIMEnv(t, newFakeSCIM(t), nil)
	for _, p := range []string{"/admin/provisioning/nope"} {
		if res, _ := s.a.get(p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/admin/provisioning/nope", "/admin/provisioning/nope/sync", "/admin/provisioning/nope/restart", "/admin/provisioning/nope/provision"} {
		if res, _ := s.a.post(p, s.targetForm("nope", "username", "alice")); res.StatusCode != 404 {
			t.Errorf("POST %s: %d", p, res.StatusCode)
		}
	}
}

// Spec: provisioning / Missing CSRF token
func TestAdminProvisioningMissingCSRF(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	form := s.targetForm("other")
	form.Del("csrf")
	if res, _ := s.a.post("/admin/provisioning/new", form); res.StatusCode != 403 {
		t.Fatalf("create %d", res.StatusCode)
	}
	form = s.targetForm("app", "base_url", "http://changed.test/scim")
	form.Del("csrf")
	if res, _ := s.a.post("/admin/provisioning/app", form); res.StatusCode != 403 {
		t.Fatalf("edit %d", res.StatusCode)
	}
	if res, _ := s.a.post("/admin/provisioning/app/delete", url.Values{}); res.StatusCode != 403 {
		t.Fatalf("delete %d", res.StatusCode)
	}
	if tg, err := s.srv.store.Target("app"); err != nil || tg.BaseURL != f.base || len(s.srv.store.Targets()) != 1 {
		t.Fatal("something was saved")
	}
}

// Spec: provisioning / Token kept
// Spec: provisioning / Token kept secret
// The pages; the log is checked in TestSCIMTokenKeptSecret.
func TestAdminProvisioningTokenKept(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	for _, p := range []string{"/admin/provisioning", "/admin/provisioning/app", "/admin"} {
		_, body := s.a.get(p)
		if strings.Contains(body, "s3cret") {
			t.Fatalf("%s shows the token", p)
		}
	}
	_, body := s.a.get("/admin/provisioning/app")
	if !strings.Contains(body, "A token is set") {
		t.Fatalf("the page does not say a token is set:\n%s", body)
	}
	if res, _ := s.a.post("/admin/provisioning/app", s.targetForm("app", "name", "Renamed")); res.StatusCode != 303 {
		t.Fatalf("save %d", res.StatusCode)
	}
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("name", "A") })
	if r := f.received(); len(r) != 1 || r[0].Header.Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("requests %v", f.lines())
	}
	// A new token replaces it.
	s.a.post("/admin/provisioning/app", s.targetForm("app", "token", "n3w"))
	if tg, _ := s.srv.store.Target("app"); tg.Token != "n3w" {
		t.Fatalf("token %q", tg.Token)
	}
}

// Spec: provisioning / Token removed
func TestAdminProvisioningTokenRemoved(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	if res, _ := s.a.post("/admin/provisioning/app", s.targetForm("app", "remove_token", "on")); res.StatusCode != 303 {
		t.Fatalf("save %d", res.StatusCode)
	}
	s.createUser("alice", nil)
	if _, ok := f.received()[0].Header["Authorization"]; ok {
		t.Fatal("Authorization sent")
	}
	if _, body := s.a.get("/admin/provisioning/app"); !strings.Contains(body, "No token is set") {
		t.Fatal("the page does not say no token is set")
	}
}

// Spec: provisioning / Target deleted (admin)
func TestAdminProvisioningTargetDeleted(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	_, page := s.a.get("/admin/provisioning/app")
	form := regexp.MustCompile(`<form[^>]*action="/admin/provisioning/app/delete"[^>]*>`).FindString(page)
	if !strings.Contains(form, "data-confirm=") || !strings.Contains(form, "keeps") {
		t.Fatalf("delete form %q", form)
	}
	res, _ := s.a.post("/admin/provisioning/app/delete", url.Values{"csrf": {s.csrf}})
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin/provisioning?msg=deleted" {
		t.Fatalf("delete %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if _, body := s.a.get("/admin/provisioning"); strings.Contains(body, `href="/admin/provisioning/app"`) {
		t.Fatal("still listed")
	}
	wantLines(t, f)
}

// Spec: provisioning / Unknown target deleted
func TestAdminProvisioningUnknownTargetDeleted(t *testing.T) {
	t.Parallel()
	s := newSCIMEnv(t, newFakeSCIM(t), nil)
	if res, _ := s.a.post("/admin/provisioning/nope/delete", url.Values{"csrf": {s.csrf}}); res.StatusCode != 404 {
		t.Fatalf("%d", res.StatusCode)
	}
}

// Every value the target form offers is accepted in the configuration.
func TestAdminProvisioningFormValuesLoad(t *testing.T) {
	t.Parallel()
	var entries []string
	n := 0
	add := func(field string, opts []option) {
		for _, o := range opts {
			n++
			b, _ := json.Marshal(o.Value)
			entries = append(entries, `{"id": "t`+itoa(int64(n))+`", "base_url": "http://a.test/scim", "`+field+`": `+string(b)+`}`)
		}
	}
	add("deprovision", deprovisionOptions)
	add("patch_style", patchStyleOptions)
	add("external_id", externalIDOptions)
	add("fault", scimFaultOptions)
	if _, err := config.Load(writeTestConfig(t, `{"admin": {"username": "admin", "password": "pw"}, "provisioning": [`+strings.Join(entries, ",")+`]}`)); err != nil {
		t.Fatal(err)
	}
}

// Spec: provisioning / Provision now
func TestAdminProvisionNow(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ScopeGroups = []string{"app-users"} }, func(c *config.Config) {
		c.Users = []config.UserSeed{{Username: "alice", Password: "pw", Groups: []string{"app-users"}}, {Username: "bob", Password: "pw", Groups: []string{"app-users"}}}
	})
	res, _ := s.a.post("/admin/provisioning/app/sync", url.Values{"csrf": {s.csrf}})
	if res.StatusCode != 303 {
		t.Fatalf("%d", res.StatusCode)
	}
	for _, u := range []string{"alice", "bob"} {
		if id, _ := f.user(u); id == "" {
			t.Fatalf("%s is not in the app when the redirect arrives", u)
		}
	}
	_, body := s.a.follow(res, "")
	if !strings.Contains(body, "4 requests succeeded, 0 failed") {
		t.Fatalf("page:\n%s", body)
	}
	// Restart reports too.
	res, _ = s.a.post("/admin/provisioning/app/restart", url.Values{"csrf": {s.csrf}})
	if _, body = s.a.follow(res, ""); !strings.Contains(body, "Restart finished: 4 requests succeeded, 0 failed") {
		t.Fatalf("restart page:\n%s", body)
	}
	// On demand, and deprovisioning on demand.
	res, _ = s.a.post("/admin/provisioning/app/deprovision", url.Values{"csrf": {s.csrf}, "username": {"alice"}})
	if _, body = s.a.follow(res, ""); !strings.Contains(body, "Deprovisioned on demand: 1 requests succeeded, 0 failed") {
		t.Fatalf("deprovision page:\n%s", body)
	}
	if _, u := f.user("alice"); u["active"] != false {
		t.Fatalf("app user %v", u)
	}
	res, _ = s.a.post("/admin/provisioning/app/provision", url.Values{"csrf": {s.csrf}, "username": {"alice"}})
	if _, body = s.a.follow(res, ""); !strings.Contains(body, "Provisioned on demand: 1 requests succeeded, 0 failed") {
		t.Fatalf("provision page:\n%s", body)
	}
}

// Spec: provisioning / Provision on demand for an unknown user
func TestAdminProvisionUnknownUser(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	for _, action := range []string{"provision", "deprovision"} {
		res, _ := s.a.post("/admin/provisioning/app/"+action, url.Values{"csrf": {s.csrf}, "username": {"nobody"}})
		_, body := s.a.follow(res, "")
		if !strings.Contains(body, "There is no user with that username") || !strings.Contains(body, `value="nobody"`) {
			t.Fatalf("%s page:\n%s", action, body)
		}
	}
	wantLines(t, f)
}

// Spec: provisioning / Action without CSRF token
func TestAdminProvisioningActionWithoutCSRF(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	for _, action := range []string{"sync", "restart", "provision", "deprovision"} {
		if res, _ := s.a.post("/admin/provisioning/app/"+action, url.Values{"username": {"alice"}}); res.StatusCode != 403 {
			t.Errorf("%s: %d", action, res.StatusCode)
		}
	}
	wantLines(t, f)
}

// Spec: provisioning / Log shown
func TestAdminProvisioningLogShown(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", nil)
	f.answer("POST /Users", scimAnswer{status: 400, body: `{"detail":"bob needs an email"}`})
	s.createUser("bob", nil)
	_, body := s.a.get("/admin/provisioning/app")
	for _, want := range []string{`GET /Users?filter=userName eq &#34;alice&#34;`, `POST /Users`, `ma-badge--danger"><span class="ma-badge-dot"></span>400`,
		`ma-badge--success"><span class="ma-badge-dot"></span>201`, "bob needs an email", "<details", "user created"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %s", want)
		}
	}
	// Newest first.
	if strings.Index(body, ">400<") > strings.Index(body, ">201<") {
		t.Error("not newest first")
	}
}

// Spec: provisioning / Empty log
func TestAdminProvisioningEmptyLog(t *testing.T) {
	t.Parallel()
	s := newSCIMEnv(t, newFakeSCIM(t), nil)
	if _, body := s.a.get("/admin/provisioning/app"); !strings.Contains(body, "Nothing has been sent yet") {
		t.Fatal("no empty state")
	}
}

// Spec: provisioning / Save with a failing target
func TestAdminUserSaveWithFailingTarget(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.provisioned("alice", nil)
	f.answer("PATCH /Users/u1", scimAnswer{status: 500, body: `{"detail":"down"}`})
	res := s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Query().Get("msg") != "saved-provisioning-failed" || loc.Query().Get("failed") != "app" {
		t.Fatalf("redirect %s", loc)
	}
	if s.user("alice").Name != "Alice Smith" {
		t.Fatal("not saved")
	}
	_, body := s.a.follow(res, "")
	if !strings.Contains(body, "Saved, but a provisioning request failed") || !strings.Contains(body, `href="/admin/provisioning/app#log"`) || !strings.Contains(body, "The app") {
		t.Fatalf("page:\n%s", body)
	}
	// Unknown IDs in the URL are not shown.
	_, body = s.a.get(loc.Path + "?msg=saved-provisioning-failed&failed=app,%3Cscript%3E,nope")
	if strings.Contains(body, "<script>") || strings.Contains(body, "nope") || strings.Count(body, `href="/admin/provisioning/app#log"`) != 1 {
		t.Fatal("unknown IDs shown")
	}
	// Created and deleted users report it too.
	f.answer("GET /Users", scimAnswer{status: 500})
	if res := s.createUser("bob", nil); !strings.Contains(res.Header.Get("Location"), "saved-provisioning-failed") {
		t.Fatalf("create redirect %s", res.Header.Get("Location"))
	}
	f.answer("PATCH /Users/u1", scimAnswer{status: 500})
	if res := s.deleteUser("alice"); !strings.HasPrefix(res.Header.Get("Location"), "/admin/users?") || !strings.Contains(res.Header.Get("Location"), "saved-provisioning-failed") {
		t.Fatalf("delete redirect %s", res.Header.Get("Location"))
	}
}

// Spec: provisioning / Save with working targets
func TestAdminUserSaveWithWorkingTargets(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.provisioned("alice", nil)
	res := s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	if loc := res.Header.Get("Location"); !strings.HasSuffix(loc, "?msg=saved") {
		t.Fatalf("redirect %s", loc)
	}
	if len(f.received()) != 1 {
		t.Fatalf("requests %v", f.lines())
	}
}
