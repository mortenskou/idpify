package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// The test API's provisioning and user endpoints (openspec change
// scim-provisioning).

// testAPICall sends a request with any method to the test API.
func (e *env) testAPICall(method, path, key, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func decodeJSON[T any](t *testing.T, body string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, body)
	}
	return v
}

// Spec: operation / Sync through the test API
func TestTestAPIProvisioningSync(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	st, body := s.testAPICall("POST", "/test/provisioning/app/sync", apiKey, "")
	out := decodeJSON[scimOutcome](t, body)
	if st != 200 || out.Target != "app" || out.Succeeded == 0 || out.Failed != 0 {
		t.Fatalf("%d %s", st, body)
	}
	for _, u := range []string{"admin", "alice", "carol"} {
		if id, _ := f.user(u); id == "" {
			t.Errorf("%s is not in the app", u)
		}
	}
	// A restart looks everyone up again.
	f.forget()
	st, body = s.testAPICall("POST", "/test/provisioning/app/sync", apiKey, `{"restart": true}`)
	if st != 200 || decodeJSON[scimOutcome](t, body).Succeeded != 6 || len(f.received()) != 6 {
		t.Fatalf("restart %d %s %v", st, body, f.lines())
	}
	if st, _ := s.testAPICall("POST", "/test/provisioning/app/sync", apiKey, `{"restart": "yes"}`); st != 400 {
		t.Fatalf("bad body %d", st)
	}
	// On demand.
	f.forget()
	if st, body := s.testAPICall("POST", "/test/provisioning/app/users/alice", apiKey, ""); st != 200 || decodeJSON[scimOutcome](t, body).Failed != 0 {
		t.Fatalf("on demand %d %s", st, body)
	}
}

// Spec: operation / Deprovision through the test API
func TestTestAPIDeprovision(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	s.testAPICall("POST", "/test/provisioning/app/users/alice", apiKey, "")
	before := s.user("alice")
	st, body := s.testAPICall("DELETE", "/test/provisioning/app/users/alice", apiKey, "")
	if out := decodeJSON[scimOutcome](t, body); st != 200 || out.Failed != 0 || out.Succeeded != 1 {
		t.Fatalf("%d %s", st, body)
	}
	if _, u := f.user("alice"); u["active"] != false {
		t.Fatalf("app user %v", u)
	}
	if after := s.user("alice"); after.Disabled || after.Name != before.Name {
		t.Fatalf("alice changed in IdPify: %+v", after)
	}
}

// Spec: operation / Unknown target or user
func TestTestAPIProvisioningUnknown(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	for _, c := range [][2]string{{"POST", "/test/provisioning/nope/sync"}, {"POST", "/test/provisioning/app/users/nobody"},
		{"DELETE", "/test/provisioning/app/users/nobody"}, {"POST", "/test/provisioning/nope/users/alice"}, {"PATCH", "/test/provisioning/nope"}} {
		body := ""
		if c[0] == "PATCH" {
			body = `{"enabled": true}`
		}
		if st, body := s.testAPICall(c[0], c[1], apiKey, body); st != 404 || !strings.Contains(body, "error") {
			t.Errorf("%s %s: %d %s", c[0], c[1], st, body)
		}
	}
	wantLines(t, f)
}

// Spec: operation / Without the key
func TestTestAPIProvisioningWithoutKey(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	for _, c := range [][2]string{{"POST", "/test/provisioning/app/sync"}, {"POST", "/test/provisioning/app/users/alice"},
		{"DELETE", "/test/provisioning/app/users/alice"}, {"PATCH", "/test/provisioning/app"}, {"GET", "/test/provisioning/app/log"},
		{"POST", "/test/users"}, {"PATCH", "/test/users/alice"}, {"DELETE", "/test/users/alice"}} {
		if st, _ := s.testAPICall(c[0], c[1], "", `{"username":"x","enabled":false}`); st != 401 {
			t.Errorf("%s %s: %d", c[0], c[1], st)
		}
	}
	wantLines(t, f)
	// Without a configured key the routes do not exist.
	off := newSCIMEnv(t, newFakeSCIM(t), nil, seededUsers)
	if st, _ := off.testAPICall("POST", "/test/provisioning/app/sync", apiKey, ""); st != 404 {
		t.Fatalf("API off: %d", st)
	}
}

// Spec: operation / Switching a target through the test API
func TestTestAPISwitchTarget(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	if st, body := s.testAPICall("PATCH", "/test/provisioning/app", apiKey, `{"enabled": false}`); st != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("switch off %d %s", st, body)
	}
	if tg, _ := s.srv.store.Target("app"); !tg.Disabled {
		t.Fatal("not saved")
	}
	st, body := s.testAPICall("POST", "/test/provisioning/app/sync", apiKey, "")
	if st != 409 || !strings.Contains(body, "switched off") {
		t.Fatalf("sync %d %s", st, body)
	}
	for _, m := range []string{"POST", "DELETE"} {
		if st, _ := s.testAPICall(m, "/test/provisioning/app/users/alice", apiKey, ""); st != 409 {
			t.Fatalf("%s on demand: %d", m, st)
		}
	}
	wantLines(t, f)
	for _, bad := range []string{``, `{}`, `{"enabled": "no"}`, `{"enabled": true, "x": 1}`} {
		if st, _ := s.testAPICall("PATCH", "/test/provisioning/app", apiKey, bad); st != 400 {
			t.Errorf("%q: %d", bad, st)
		}
	}
	if st, _ := s.testAPICall("PATCH", "/test/provisioning/app", apiKey, `{"enabled": true}`); st != 200 {
		t.Fatalf("switch on %d", st)
	}
	wantLines(t, f)
}

// Spec: operation / Log read by a test
func TestTestAPIProvisioningLog(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	s.testAPICall("POST", "/test/provisioning/app/users/alice", apiKey, "")
	st, body := s.testAPICall("GET", "/test/provisioning/app/log", apiKey, "")
	if st != 200 || strings.Contains(body, "s3cret") {
		t.Fatalf("%d %s", st, body)
	}
	l := decodeJSON[[]map[string]any](t, body)
	if len(l) != 2 || l[0]["method"] != "POST" || l[0]["path"] != "/Users" || l[0]["status"] != float64(201) ||
		!strings.Contains(l[0]["request"].(string), `"userName":"alice"`) || l[0]["trigger"] != "on demand" {
		t.Fatalf("log %s", body)
	}
	for _, k := range []string{"seq", "time", "trigger", "method", "path", "request", "status", "response"} {
		if _, ok := l[0][k]; !ok {
			t.Errorf("entry without %s", k)
		}
	}
}

// Spec: operation / Only new entries
func TestTestAPIProvisioningLogAfter(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	s.testAPICall("POST", "/test/provisioning/app/sync", apiKey, "")
	_, body := s.testAPICall("GET", "/test/provisioning/app/log", apiKey, "")
	newest := int64(decodeJSON[[]scimLogEntry](t, body)[0].Seq)
	s.testAPICall("PATCH", "/test/users/alice", apiKey, `{"name": "Alice Smith"}`)
	_, body = s.testAPICall("GET", "/test/provisioning/app/log?after="+itoa(newest), apiKey, "")
	l := decodeJSON[[]scimLogEntry](t, body)
	if len(l) != 1 || l[0].Method != "PATCH" || l[0].Trigger != "user updated" {
		t.Fatalf("log after %d: %s", newest, body)
	}
	if st, _ := s.testAPICall("GET", "/test/provisioning/app/log?after=x", apiKey, ""); st != 400 {
		t.Fatalf("bad after: %d", st)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// Spec: operation / Unknown target log
func TestTestAPIProvisioningLogUnknown(t *testing.T) {
	t.Parallel()
	s := newSCIMEnv(t, newFakeSCIM(t), nil, withAPI)
	if st, _ := s.testAPICall("GET", "/test/provisioning/nope/log", apiKey, ""); st != 404 {
		t.Fatalf("%d", st)
	}
}

// userAnswer is the test API's answer about a user.
type userAnswer struct {
	ID           string        `json:"id"`
	Username     string        `json:"username"`
	Provisioning []scimOutcome `json:"provisioning"`
}

func appSucceeded(t *testing.T, a userAnswer) {
	t.Helper()
	if len(a.Provisioning) != 1 || a.Provisioning[0].Target != "app" || a.Provisioning[0].Succeeded == 0 || a.Provisioning[0].Failed != 0 {
		t.Fatalf("provisioning %+v", a.Provisioning)
	}
}

// Spec: operation / User lifecycle without a browser
func TestTestAPIUserLifecycle(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Deprovision = config.DeprovisionDelete }, withAPI)
	st, body := s.testAPICall("POST", "/test/users", apiKey, `{"username": "alice", "password": "pw-123456", "email": "alice@example.com",
		"name": "Alice", "groups": ["eng"], "claims": {"department": "R&D"}}`)
	a := decodeJSON[userAnswer](t, body)
	if st != 201 || a.Username != "alice" || a.ID == "" {
		t.Fatalf("create %d %s", st, body)
	}
	appSucceeded(t, a)
	u := s.user("alice")
	if u.ID != a.ID || u.Email != "alice@example.com" || u.Name != "Alice" || u.Groups[0] != "eng" || u.Claims["department"] != "R&D" || u.Admin || u.Disabled {
		t.Fatalf("stored %+v", u)
	}
	aid, _ := f.user("alice")
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users")

	f.forget()
	st, body = s.testAPICall("PATCH", "/test/users/alice", apiKey, `{"disabled": true}`)
	if st != 200 {
		t.Fatalf("patch %d %s", st, body)
	}
	appSucceeded(t, decodeJSON[userAnswer](t, body))
	if u := s.user("alice"); !u.Disabled || u.Name != "Alice" || u.Email != "alice@example.com" {
		t.Fatalf("after PATCH %+v", u)
	}
	wantLines(t, f, "PATCH /Users/"+aid)
	wantOps(t, f.received()[0], "replace active=false")

	f.forget()
	st, body = s.testAPICall("DELETE", "/test/users/alice", apiKey, "")
	if st != 200 {
		t.Fatalf("delete %d %s", st, body)
	}
	appSucceeded(t, decodeJSON[userAnswer](t, body))
	wantLines(t, f, "DELETE /Users/"+aid)
	if _, err := s.srv.store.UserByUsername("alice"); err == nil {
		t.Fatal("alice still exists")
	}
}

// Spec: operation / Refused user requests
func TestTestAPIRefusedUserRequests(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	before := s.srv.store.Users()
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/test/users", `{"username": "ALICE"}`, 409},
		{"POST", "/test/users", `not json`, 400},
		{"POST", "/test/users", `{"username": "dave", "nickname": "d"}`, 400},
		{"POST", "/test/users", `{"username": " "}`, 400},
		{"POST", "/test/users", `{"username": "dave", "claims": [1]}`, 400},
		{"PATCH", "/test/users/alice", `{"email": 5}`, 400},
		{"PATCH", "/test/users/alice", `{"username": "carol"}`, 409},
		{"PATCH", "/test/users/nobody", `{"name": "x"}`, 404},
		{"DELETE", "/test/users/nobody", ``, 404},
		{"DELETE", "/test/users/admin", ``, 400},
		{"PATCH", "/test/users/admin", `{"name": "x"}`, 400},
	} {
		if st, body := s.testAPICall(c.method, c.path, apiKey, c.body); st != c.status || !strings.Contains(body, "error") {
			t.Errorf("%s %s %s: %d %s, want %d", c.method, c.path, c.body, st, body, c.status)
		}
	}
	if got := s.srv.store.Users(); !reflectDeepEqualJSON(got, before) {
		t.Fatal("a refused request changed the users")
	}
	wantLines(t, f)
}

// Spec: operation / Created user can sign in
func TestTestAPICreatedUserCanSignIn(t *testing.T) {
	t.Parallel()
	s := newSCIMEnv(t, newFakeSCIM(t), nil, withAPI)
	if st, body := s.testAPICall("POST", "/test/users", apiKey, `{"username": "alice", "password": "pw-123456"}`); st != 201 {
		t.Fatalf("%d %s", st, body)
	}
	if !s.canLogIn("alice", "pw-123456") || s.canLogIn("alice", "wrong") {
		t.Fatal("sign-in")
	}
	// A changed password works too; an admin flag makes an administrator.
	s.testAPICall("PATCH", "/test/users/alice", apiKey, `{"password": "pw-654321", "admin": true}`)
	if !s.canLogIn("alice", "pw-654321") || !s.user("alice").Admin {
		t.Fatal("changed password or admin flag")
	}
}

// Concurrent user changes, two targets: every user ends up in both apps
// once (run with -race).
func TestSCIMConcurrentChanges(t *testing.T) {
	t.Parallel()
	f1, f2 := newFakeSCIM(t), newFakeSCIM(t)
	s := newSCIMEnv(t, f1, withGroups, withAPI, func(c *config.Config) {
		c.Provisioning = append(c.Provisioning, config.ProvisioningSeed{ID: "second", BaseURL: f2.base, ProvisionGroups: true,
			Deprovision: config.DeprovisionDisable, PatchStyle: config.PatchEntra})
	})
	done := make(chan struct{})
	for i := range 6 {
		go func() {
			defer func() { done <- struct{}{} }()
			name := "user" + itoa(int64(i))
			s.testAPICall("POST", "/test/users", apiKey, `{"username": "`+name+`", "groups": ["g"]}`)
			s.testAPICall("PATCH", "/test/users/"+name, apiKey, `{"name": "N `+name+`"}`)
		}()
	}
	for range 6 {
		<-done
	}
	for _, f := range []*fakeSCIM{f1, f2} {
		_, g := f.group("g")
		if len(f.users) != 6 || g == nil || len(g.Members) != 6 {
			t.Fatalf("app has %d users, group %+v", len(f.users), g)
		}
	}
}
