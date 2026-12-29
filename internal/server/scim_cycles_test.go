package server

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Scheduled provisioning cycles and quarantine (openspec change
// provisioning-cycles).

// newCycleEnv is a SCIM env with the test API, user alice configured (not
// yet in the app, as a start sends nothing), and target app with the
// cycle interval every ("" for none).
func newCycleEnv(t *testing.T, f *fakeSCIM, every string, mod func(p *config.ProvisioningSeed)) *scimEnv {
	t.Helper()
	return newSCIMEnv(t, f, func(p *config.ProvisioningSeed) {
		p.CycleInterval = every
		if mod != nil {
			mod(p)
		}
	}, withAPI, func(c *config.Config) {
		c.Users = []config.UserSeed{{Username: "alice", Password: "alice-pass", Email: "alice@example.test"}}
	})
}

// triggers lists the distinct triggers of a target's log, oldest first.
func (s *scimEnv) triggers(target string) []string {
	var out []string
	log := s.logOf(target)
	for i := len(log) - 1; i >= 0; i-- {
		if !slices.Contains(out, log[i].Trigger) {
			out = append(out, log[i].Trigger)
		}
	}
	return out
}

func TestSCIMCycles(t *testing.T) {
	t.Parallel()

	f := newFakeSCIM(t)
	s := newCycleEnv(t, f, "40m", nil)
	// Spec: provisioning / No cycle before the interval
	s.advance("39m")
	if got := f.received(); len(got) != 0 {
		t.Fatalf("39 minutes in, the app received %v", f.lines())
	}
	// Spec: provisioning / Cycle after the interval
	s.advance("1m")
	if id, _ := f.user("alice"); id == "" {
		t.Fatalf("alice is not in the app after 40 minutes: %v", f.lines())
	}
	if got := s.triggers("app"); !slices.Equal(got, []string{trigCycle}) {
		t.Errorf("log triggers %v, want [%s]", got, trigCycle)
	}
	// The next cycle comes one interval after this one and catches up on a
	// change made behind provisioning's back.
	f.forget()
	if _, err := s.srv.store.UpdateUser(s.user("alice").ID, func(u *store.User) error { u.Email = "alice2@example.test"; return nil }); err != nil {
		t.Fatal(err)
	}
	s.advance("39m")
	if got := f.received(); len(got) != 0 {
		t.Fatalf("39 minutes after the first cycle, the app received %v", f.lines())
	}
	s.advance("1m")
	if got := f.lines(); len(got) != 1 || !strings.HasPrefix(got[0], "PATCH /Users/") {
		t.Errorf("second cycle sent %v, want one PATCH", got)
	}

	// Spec: provisioning / Target without a cycle interval
	f2 := newFakeSCIM(t)
	s2 := newCycleEnv(t, f2, "", nil)
	s2.advance("24h")
	if got := f2.received(); len(got) != 0 {
		t.Errorf("a target without cycles received %v", f2.lines())
	}

	// Spec: provisioning / Switched-off target runs no cycles
	f3 := newFakeSCIM(t)
	off := false
	s3 := newCycleEnv(t, f3, "40m", func(p *config.ProvisioningSeed) { p.Enabled = &off })
	s3.advance("40m")
	if got := f3.received(); len(got) != 0 {
		t.Errorf("a switched-off target received %v", f3.lines())
	}
}

// quar returns target app's quarantine, nil for none.
func (s *scimEnv) quar() *quarantine {
	s.t.Helper()
	t, err := s.srv.store.Target("app")
	if err != nil {
		s.t.Fatal(err)
	}
	return s.srv.cycleOf(t).quar
}

// withBob adds user bob, configured like alice.
func withBob(c *config.Config) {
	c.Users = append(c.Users, config.UserSeed{Username: "bob", Password: "bob-pass", Email: "bob@example.test"})
}

func TestSCIMQuarantineStarts(t *testing.T) {
	t.Parallel()

	// Spec: provisioning / Credentials refused
	f := newFakeSCIM(t)
	f.token = "another-token"
	s := newCycleEnv(t, f, "40m", nil)
	s.advance("40m")
	if q := s.quar(); q == nil || q.Reason != reasonCredentials {
		t.Fatalf("after a 401: quarantine %+v", q)
	}
	f.forget()
	s.advance("40m")
	if got := f.received(); len(got) != 0 {
		t.Errorf("a quarantined target got a regular cycle: %v", f.lines())
	}

	// Spec: provisioning / Most requests fail
	f = newFakeSCIM(t)
	// Every POST fails: the admin's, alice's and bob's.
	f.answer("POST /Users", scimAnswer{status: 500}, scimAnswer{status: 500}, scimAnswer{status: 500})
	s = newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.CycleInterval = "40m" }, withAPI, func(c *config.Config) {
		c.Users = []config.UserSeed{{Username: "alice", Password: "alice-pass"}}
	}, withBob)
	s.advance("40m")
	if q := s.quar(); q == nil || q.Reason != reasonFailures {
		t.Fatalf("three of six requests failed: quarantine %+v (%v)", q, f.lines())
	}

	// Spec: provisioning / Few requests fail
	f = newFakeSCIM(t)
	f.answer("POST /Users", scimAnswer{status: 500})
	s = newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.CycleInterval = "40m" }, withAPI, func(c *config.Config) {
		c.Users = nil
		for i := range 10 {
			name := "user" + strconv.Itoa(i)
			c.Users = append(c.Users, config.UserSeed{Username: name, Password: name + "-pass"})
		}
	})
	s.advance("40m")
	if q := s.quar(); q != nil {
		t.Fatalf("one of 22 requests failed: quarantine %+v", q)
	}
	f.forget()
	s.advance("40m")
	if got := f.lines(); len(got) == 0 {
		t.Error("no cycle 40 minutes after a cycle with few failures")
	}

	// Spec: provisioning / No quarantine without cycles
	f = newFakeSCIM(t)
	f.token = "another-token"
	s = newCycleEnv(t, f, "", nil)
	res, _ := s.a.post("/admin/provisioning/app/sync", url.Values{"csrf": {s.csrf}})
	if res.StatusCode != 303 {
		t.Fatalf("provision now: %d", res.StatusCode)
	}
	if q := s.quar(); q != nil {
		t.Errorf("a target without cycles was quarantined: %+v", q)
	}
	f.forget()
	s.createUser("carol", nil)
	if got := f.received(); len(got) == 0 {
		t.Error("a user change was not sent to a target without cycles")
	}
}

// setToken changes the bearer token the fake requires.
func (f *fakeSCIM) setToken(tok string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token = tok
}

// quarantined is a cycle env whose app refuses IdPify's token, put in
// quarantine by its first cycle.
func quarantined(t *testing.T) (*fakeSCIM, *scimEnv) {
	t.Helper()
	f := newFakeSCIM(t)
	f.setToken("another-token")
	s := newCycleEnv(t, f, "40m", nil)
	s.advance("40m")
	if s.quar() == nil {
		t.Fatal("not in quarantine after a 401")
	}
	return f, s
}

// retried moves the clock and reports whether a retry ran meanwhile.
func (s *scimEnv) retried(d string) bool {
	s.t.Helper()
	s.f.forget()
	before := len(s.logOf("app"))
	s.advance(d)
	log := s.logOf("app")
	return len(log) > before && log[0].Trigger == trigRetry
}

func TestSCIMQuarantineRetries(t *testing.T) {
	t.Parallel()

	// Spec: provisioning / Retry times
	_, s := quarantined(t)
	since := s.quar().Since
	for _, step := range []struct {
		advance string
		retry   bool
	}{{"5h59m", false}, {"1m", true}, {"5h59m", false}, {"1m", true}, {"11h59m", false}, {"1m", true}, {"23h59m", false}, {"1m", true}} {
		if got := s.retried(step.advance); got != step.retry {
			t.Fatalf("after %s more (%s since the first failure): retry %v, want %v", step.advance, s.srv.now().Sub(since).Round(time.Minute), got, step.retry)
		}
	}

	// Spec: provisioning / Failed retry keeps the schedule
	_, s = quarantined(t)
	since = s.quar().Since
	if !s.retried("6h") {
		t.Fatal("no retry at 6 hours")
	}
	if q := s.quar(); q == nil || !q.Since.Equal(since) {
		t.Fatalf("after a failed retry: quarantine %+v, want since %v", q, since)
	}
	if s.retried("5h59m") || !s.retried("1m") {
		t.Error("the second retry did not come 12 hours after the first failure")
	}

	// Spec: provisioning / Successful retry ends quarantine
	f, s := quarantined(t)
	f.setToken("s3cret")
	if !s.retried("6h") {
		t.Fatal("no retry at 6 hours")
	}
	if q := s.quar(); q != nil {
		t.Fatalf("a successful retry kept the quarantine %+v", q)
	}
	if _, err := s.srv.store.UpdateUser(s.user("alice").ID, func(u *store.User) error { u.Email = "alice2@example.test"; return nil }); err != nil {
		t.Fatal(err)
	}
	f.forget()
	s.advance("39m")
	if len(f.received()) != 0 {
		t.Fatalf("a cycle came before the interval: %v", f.lines())
	}
	s.advance("1m")
	if log := s.logOf("app"); len(f.received()) == 0 || log[0].Trigger != trigCycle {
		t.Errorf("no regular cycle one interval after the quarantine ended: %v", f.lines())
	}

	// Spec: provisioning / Switched off after 28 days
	f, s = quarantined(t)
	s.advance("672h")
	if tg, _ := s.srv.store.Target("app"); !tg.Disabled {
		t.Fatal("the target is still on after 28 days in quarantine")
	}
	s.a, s.csrf = s.signIn("admin", "admin-pass") // the session expired meanwhile
	if _, body := s.a.get("/admin/provisioning"); !strings.Contains(body, "Switched off") {
		t.Error("the targets list does not show the target switched off")
	}
	f.forget()
	s.createUser("carol", nil)
	s.advance("24h")
	if got := f.received(); len(got) != 0 {
		t.Errorf("a target switched off after quarantine received %v", f.lines())
	}

	// Spec: provisioning / Restart ends quarantine
	f, s = quarantined(t)
	f.setToken("s3cret")
	f.forget()
	if res, _ := s.a.post("/admin/provisioning/app/restart", url.Values{"csrf": {s.csrf}}); res.StatusCode != 303 {
		t.Fatalf("restart: %d", res.StatusCode)
	}
	if q := s.quar(); q != nil {
		t.Errorf("restart kept the quarantine %+v", q)
	}
	if got := f.lines(); !slices.Contains(got, `GET /Users?filter=userName eq "alice"`) {
		t.Errorf("restart did not look alice up again: %v", got)
	}

	// The test API's reset ends it too.
	_, s = quarantined(t)
	if st, body := s.testAPICall("POST", "/test/reset", apiKey, ""); st != 204 && st != 200 {
		t.Fatalf("reset: %d %s", st, body)
	}
	if q := s.quar(); q != nil {
		t.Errorf("reset kept the quarantine %+v", q)
	}
}

func TestSCIMQuarantineHoldsChanges(t *testing.T) {
	t.Parallel()

	// Spec: provisioning / Change held back
	f, s := quarantined(t)
	f.setToken("s3cret")
	f.forget()
	res := s.saveUser("alice", func(v url.Values) { v.Set("email", "alice2@example.test") })
	loc := res.Header.Get("Location")
	if !strings.Contains(loc, "msg=saved-provisioning-held") || !strings.Contains(loc, "held=app") {
		t.Errorf("save redirected to %q", loc)
	}
	if _, body := s.a.get(loc); !strings.Contains(body, "The app") || !strings.Contains(body, "quarantine") {
		t.Error("the page does not name the target that held the change back")
	}
	st, body := s.testAPICall("POST", "/test/users", apiKey, `{"username": "bob", "password": "bob-pass"}`)
	if st != 201 || !strings.Contains(body, `{"target":"app","succeeded":0,"failed":0,"held":true}`) {
		t.Errorf("test API create: %d %s", st, body)
	}
	if got := f.received(); len(got) != 0 {
		t.Fatalf("a quarantined target received %v", f.lines())
	}

	// Spec: provisioning / On demand during quarantine
	if st, body := s.testAPICall("POST", "/test/provisioning/app/users/alice", apiKey, ""); st != 200 {
		t.Fatalf("on demand: %d %s", st, body)
	}
	if got := f.lines(); len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), "alice") {
		t.Errorf("on demand during quarantine sent %v", got)
	}
}

// groupRecord is target app's record of a group, nil for none.
func (s *scimEnv) groupRecord(name string) *store.ProvisionedGroup {
	return s.srv.store.Provisioned("app").Groups[name]
}

func TestSCIMGoneGroups(t *testing.T) {
	t.Parallel()

	// Spec: provisioning / Last member leaves
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	gid, _ := f.group("admins")
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("groups", "") })
	wantLines(t, f, "DELETE /Groups/"+gid)
	if g := s.groupRecord("admins"); g != nil {
		t.Errorf("record kept: %+v", g)
	}

	// Spec: provisioning / Group already gone at the app
	f = newFakeSCIM(t)
	s = newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	gid, _ = f.group("admins")
	f.mu.Lock()
	delete(f.groups, gid)
	f.mu.Unlock()
	f.forget()
	if loc := s.saveUser("alice", func(v url.Values) { v.Set("groups", "") }).Header.Get("Location"); strings.Contains(loc, "failed") {
		t.Errorf("a 404 for a gone group counted as a failure: %s", loc)
	}
	wantLines(t, f, "DELETE /Groups/"+gid)
	if g := s.groupRecord("admins"); g != nil {
		t.Errorf("record kept after a 404: %+v", g)
	}

	// Spec: provisioning / Delete refused
	f = newFakeSCIM(t)
	s = newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	gid, _ = f.group("admins")
	f.answer("DELETE /Groups/"+gid, scimAnswer{status: 500})
	s.saveUser("alice", func(v url.Values) { v.Set("groups", "") })
	if g := s.groupRecord("admins"); g == nil {
		t.Fatal("the record was dropped after a refused delete")
	}
	f.forget()
	if res, _ := s.a.post("/admin/provisioning/app/sync", url.Values{"csrf": {s.csrf}}); res.StatusCode != 303 {
		t.Fatalf("provision now: %d", res.StatusCode)
	}
	if !slices.Contains(f.lines(), "DELETE /Groups/"+gid) {
		t.Errorf("the next sync did not delete the group again: %v", f.lines())
	}
	if g := s.groupRecord("admins"); g != nil {
		t.Errorf("record kept after the delete: %+v", g)
	}

	// Spec: provisioning / Group out of scope
	f = newFakeSCIM(t)
	s = newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ProvisionGroups, p.ScopeGroups = true, []string{"admins", "staff"} })
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins, staff") })
	gid, _ = f.group("admins")
	tg, _ := s.srv.store.Target("app")
	tg.ScopeGroups = []string{"staff"}
	if err := s.srv.store.PutTarget(tg, false); err != nil {
		t.Fatal(err)
	}
	f.forget()
	if res, _ := s.a.post("/admin/provisioning/app/sync", url.Values{"csrf": {s.csrf}}); res.StatusCode != 303 {
		t.Fatalf("provision now: %d", res.StatusCode)
	}
	if !slices.Contains(f.lines(), "DELETE /Groups/"+gid) {
		t.Errorf("a group out of scope was not deleted: %v", f.lines())
	}
}

// targetStatus is GET /test/provisioning/{target}'s answer.
type targetStatus struct {
	Target        string     `json:"target"`
	Enabled       bool       `json:"enabled"`
	CycleInterval string     `json:"cycle_interval"`
	NextCycle     *time.Time `json:"next_cycle"`
	Quarantine    *struct {
		Since     time.Time `json:"since"`
		Reason    string    `json:"reason"`
		NextRetry time.Time `json:"next_retry"`
	} `json:"quarantine"`
}

func TestSCIMStatus(t *testing.T) {
	t.Parallel()

	// Spec: provisioning / Status of a quarantined target
	_, s := quarantined(t)
	if _, body := s.a.get("/admin/provisioning"); !strings.Contains(body, "Quarantined") {
		t.Error("the targets list does not mark the target quarantined")
	}
	if _, body := s.a.get("/admin/provisioning/app"); !strings.Contains(body, reasonCredentials) || !strings.Contains(body, "Next retry") {
		t.Error("the target page does not show the quarantine")
	}
	st, body := s.testAPICall("GET", "/test/provisioning/app", apiKey, "")
	var a targetStatus
	if err := json.Unmarshal([]byte(body), &a); st != 200 || err != nil {
		t.Fatalf("status: %d %s %v", st, body, err)
	}
	if q := a.Quarantine; a.Target != "app" || !a.Enabled || a.CycleInterval != "40m" || q == nil || q.Reason != reasonCredentials || !q.NextRetry.Equal(q.Since.Add(6*time.Hour)) {
		t.Errorf("status %s", body)
	}

	// A target with cycles and no quarantine: the next cycle, no
	// quarantine.
	f := newFakeSCIM(t)
	s = newCycleEnv(t, f, "40m", nil)
	_, body = s.testAPICall("GET", "/test/provisioning/app", apiKey, "")
	a = targetStatus{}
	json.Unmarshal([]byte(body), &a)
	if a.NextCycle == nil || a.Quarantine != nil || a.NextCycle.Sub(s.srv.now()) > 40*time.Minute || a.NextCycle.Sub(s.srv.now()) < 39*time.Minute {
		t.Errorf("status without quarantine %s", body)
	}
	if _, body := s.a.get("/admin/provisioning/app"); !strings.Contains(body, "Every 40m") {
		t.Error("the target page does not show the cycle interval")
	}

	// Spec: provisioning / Status of an unknown target
	if st, body := s.testAPICall("GET", "/test/provisioning/nope", apiKey, ""); st != 404 {
		t.Errorf("unknown target: %d %s", st, body)
	}

	// Spec: provisioning / Invalid cycle interval
	form := url.Values{"csrf": {s.csrf}, "id": {"other"}, "base_url": {f.base}, "enabled": {"on"},
		"deprovision": {"disable"}, "patch_style": {"standard"}, "fault": {""}, "cycle_interval": {"30s"}}
	res, body := s.a.post("/admin/provisioning/new", form)
	if res.StatusCode != 400 || !strings.Contains(body, "cycle_interval") && !strings.Contains(body, "Cycle interval") {
		t.Errorf("invalid interval: %d", res.StatusCode)
	}
	if _, err := s.srv.store.Target("other"); err == nil {
		t.Error("a target with an invalid interval was saved")
	}
	form.Set("cycle_interval", "2h")
	if res, _ := s.a.post("/admin/provisioning/new", form); res.StatusCode != 303 {
		t.Fatalf("valid interval: %d", res.StatusCode)
	}
	if tg, _ := s.srv.store.Target("other"); tg.CycleInterval != "2h" {
		t.Errorf("stored interval %q", tg.CycleInterval)
	}
	if _, body := s.a.get("/admin/provisioning/other"); !strings.Contains(body, `value="2h"`) {
		t.Error("the form does not show the stored interval")
	}
}
