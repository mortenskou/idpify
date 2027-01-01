package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// SCIM provisioning (openspec change scim-provisioning): IdPify is a SCIM
// 2.0 client. fakeSCIM is the app's SCIM server.

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimEntSchema   = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimEmailPath   = `emails[type eq "work"].value`
)

// scimReq is one request the fake app received.
type scimReq struct {
	Method, Path string // Path relative to the SCIM base, without the query
	Query        url.Values
	Header       http.Header
	Body         []byte
}

// line is the request as "METHOD /path?decoded query".
func (r scimReq) line() string {
	s := r.Method + " " + r.Path
	if len(r.Query) > 0 {
		var q []string
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range r.Query {
				if !yield(k) {
					return
				}
			}
		}) {
			q = append(q, k+"="+r.Query.Get(k))
		}
		s += "?" + strings.Join(q, "&")
	}
	return s
}

func (r scimReq) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("%s: body is not a JSON object: %v\n%s", r.line(), err, r.Body)
	}
	return m
}

// ops returns the Operations of a PATCH request.
func (r scimReq) ops(t *testing.T) []map[string]any {
	t.Helper()
	m := r.json(t)
	if s, _ := m["schemas"].([]any); len(s) != 1 || s[0] != scimPatchSchema {
		t.Fatalf("%s: schemas %v", r.line(), m["schemas"])
	}
	var out []map[string]any
	for _, o := range m["Operations"].([]any) {
		out = append(out, o.(map[string]any))
	}
	return out
}

// scimAnswer is a scripted answer for one request.
type scimAnswer struct {
	status   int
	body     string
	delay    time.Duration
	redirect string
}

type fakeSCIM struct {
	t    *testing.T
	ts   *httptest.Server
	base string
	mu   sync.Mutex
	// users and groups by app-side ID; a user is held as flat attribute
	// paths, a group as displayName, externalId and member IDs.
	users  map[string]map[string]any
	groups map[string]*fakeGroup
	next   int
	reqs   []scimReq
	// script answers "METHOD /path" requests in order, before the fake's
	// own handling; idFor gives the ID the next created user gets.
	script map[string][]scimAnswer
	idFor  map[string]string
	// token, when set, is required as the bearer token (401 otherwise).
	token string
}

type fakeGroup struct {
	DisplayName, ExternalID string
	Members                 []string
}

func newFakeSCIM(t *testing.T) *fakeSCIM {
	t.Helper()
	f := &fakeSCIM{t: t, users: map[string]map[string]any{}, groups: map[string]*fakeGroup{}, script: map[string][]scimAnswer{}, idFor: map[string]string{}}
	f.ts = httptest.NewServer(http.HandlerFunc(f.serve))
	f.base = f.ts.URL + "/scim/v2"
	t.Cleanup(f.ts.Close)
	return f
}

// answer scripts the next answers to "METHOD /path".
func (f *fakeSCIM) answer(key string, a ...scimAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script[key] = append(f.script[key], a...)
}

func (f *fakeSCIM) received() []scimReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func (f *fakeSCIM) lines() []string {
	var out []string
	for _, r := range f.received() {
		out = append(out, r.line())
	}
	return out
}

// forget drops the recorded requests.
func (f *fakeSCIM) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = nil
}

// user returns the app's user with that userName, or nil.
func (f *fakeSCIM) user(name string) (string, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, u := range f.users {
		if u["userName"] == name {
			return id, u
		}
	}
	return "", nil
}

func (f *fakeSCIM) group(name string) (string, *fakeGroup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, g := range f.groups {
		if g.DisplayName == name {
			return id, g
		}
	}
	return "", nil
}

// put adds a user to the app directly.
func (f *fakeSCIM) put(id string, attrs map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[id] = attrs
}

func (f *fakeSCIM) write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	if v != nil {
		json.NewEncoder(w).Encode(v)
	}
}

func scimError(status int, detail string) map[string]any {
	return map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": fmt.Sprint(status), "detail": detail}
}

func (f *fakeSCIM) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path, ok := strings.CutPrefix(r.URL.Path, "/scim/v2")
	if !ok {
		path = "OUTSIDE " + r.URL.EscapedPath()
	} else if r.URL.RawPath != "" {
		path = strings.TrimPrefix(r.URL.EscapedPath(), "/scim/v2")
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, scimReq{r.Method, path, r.URL.Query(), r.Header.Clone(), body})
	key := r.Method + " " + path
	var scripted *scimAnswer
	if q := f.script[key]; len(q) > 0 {
		scripted = &q[0]
		f.script[key] = q[1:]
	}
	token := f.token
	f.mu.Unlock()
	if scripted != nil {
		if scripted.delay > 0 {
			select {
			case <-time.After(scripted.delay):
			case <-r.Context().Done():
				return
			}
		}
		if scripted.redirect != "" {
			http.Redirect(w, r, scripted.redirect, scripted.status)
			return
		}
		w.Header().Set("Content-Type", "application/scim+json")
		w.WriteHeader(scripted.status)
		io.WriteString(w, scripted.body)
		return
	}
	if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
		f.write(w, 401, scimError(401, "bad token"))
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == "GET" && path == "/Users":
		name := filterValue(r.URL.Query().Get("filter"), "userName")
		var res []any
		for id, u := range f.users {
			if strings.EqualFold(fmt.Sprint(u["userName"]), name) {
				res = append(res, map[string]any{"id": id, "userName": u["userName"]})
			}
		}
		f.write(w, 200, map[string]any{"schemas": []string{scimListSchema}, "totalResults": len(res), "Resources": res, "startIndex": 1, "itemsPerPage": len(res)})
	case r.Method == "POST" && path == "/Users":
		var m map[string]any
		json.Unmarshal(body, &m)
		for _, u := range f.users {
			if u["userName"] == m["userName"] {
				f.write(w, 409, scimError(409, "userName taken"))
				return
			}
		}
		f.next++
		id := fmt.Sprintf("u%d", f.next)
		if v, ok := f.idFor[fmt.Sprint(m["userName"])]; ok {
			id = v
		}
		f.users[id] = flattenSCIMUser(m)
		out := map[string]any{"id": id}
		for k, v := range m {
			out[k] = v
		}
		f.write(w, 201, out)
	case r.Method == "PATCH" && strings.HasPrefix(path, "/Users/"):
		u := f.users[pathID(path, "/Users/")]
		if u == nil {
			f.write(w, 404, scimError(404, "no such user"))
			return
		}
		var m struct{ Operations []map[string]any }
		json.Unmarshal(body, &m)
		for _, op := range m.Operations {
			p, _ := op["path"].(string)
			switch strings.ToLower(fmt.Sprint(op["op"])) {
			case "add", "replace":
				if p == "" {
					for k, v := range op["value"].(map[string]any) {
						u[k] = scimBool(v)
					}
				} else {
					u[p] = scimBool(op["value"])
				}
			case "remove":
				delete(u, p)
				if p == `emails[type eq "work"]` {
					delete(u, scimEmailPath)
				}
			}
		}
		f.write(w, 200, map[string]any{"id": pathID(path, "/Users/")})
	case r.Method == "DELETE" && strings.HasPrefix(path, "/Users/"):
		id := pathID(path, "/Users/")
		if f.users[id] == nil {
			f.write(w, 404, scimError(404, "no such user"))
			return
		}
		delete(f.users, id)
		w.WriteHeader(204)
	case r.Method == "GET" && path == "/Groups":
		name := filterValue(r.URL.Query().Get("filter"), "displayName")
		var res []any
		for id, g := range f.groups {
			if g.DisplayName == name {
				res = append(res, map[string]any{"id": id, "displayName": g.DisplayName})
			}
		}
		f.write(w, 200, map[string]any{"schemas": []string{scimListSchema}, "totalResults": len(res), "Resources": res})
	case r.Method == "POST" && path == "/Groups":
		var m map[string]any
		json.Unmarshal(body, &m)
		f.next++
		id := fmt.Sprintf("g%d", f.next)
		f.groups[id] = &fakeGroup{DisplayName: fmt.Sprint(m["displayName"]), ExternalID: fmt.Sprint(m["externalId"])}
		f.write(w, 201, map[string]any{"id": id, "displayName": m["displayName"]})
	case r.Method == "PATCH" && strings.HasPrefix(path, "/Groups/"):
		g := f.groups[pathID(path, "/Groups/")]
		if g == nil {
			f.write(w, 404, scimError(404, "no such group"))
			return
		}
		var m struct{ Operations []map[string]any }
		json.Unmarshal(body, &m)
		for _, op := range m.Operations {
			p, _ := op["path"].(string)
			vals, _ := op["value"].([]any)
			switch strings.ToLower(fmt.Sprint(op["op"])) {
			case "add":
				for _, v := range vals {
					g.Members = append(g.Members, fmt.Sprint(v.(map[string]any)["value"]))
				}
			case "remove":
				if id := filterValue(strings.TrimSuffix(strings.TrimPrefix(p, "members["), "]"), "value"); id != "" {
					g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == id })
				}
				for _, v := range vals {
					id := fmt.Sprint(v.(map[string]any)["value"])
					g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == id })
				}
			}
		}
		w.WriteHeader(204)
	case r.Method == "DELETE" && strings.HasPrefix(path, "/Groups/"):
		id := pathID(path, "/Groups/")
		if f.groups[id] == nil {
			f.write(w, 404, scimError(404, "no such group"))
			return
		}
		delete(f.groups, id)
		w.WriteHeader(204)
	default:
		f.write(w, 404, scimError(404, "unknown endpoint"))
	}
}

// pathID is the unescaped ID after prefix in an escaped path.
func pathID(path, prefix string) string {
	id, err := url.PathUnescape(strings.TrimPrefix(path, prefix))
	if err != nil {
		return ""
	}
	return id
}

// filterValue returns v from `attr eq "v"`.
func filterValue(filter, attr string) string {
	rest, ok := strings.CutPrefix(filter, attr+` eq "`)
	if !ok || !strings.HasSuffix(rest, `"`) {
		return ""
	}
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(strings.TrimSuffix(rest, `"`))
}

func scimBool(v any) any {
	switch v {
	case "True":
		return true
	case "False":
		return false
	}
	return v
}

// flattenSCIMUser turns a created user resource into attribute paths.
func flattenSCIMUser(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		switch k {
		case "schemas":
		case "name":
			for nk, nv := range v.(map[string]any) {
				out["name."+nk] = nv
			}
		case "emails":
			for _, e := range v.([]any) {
				if e := e.(map[string]any); e["type"] == "work" {
					out[scimEmailPath] = e["value"]
				}
			}
		case scimEntSchema:
			for ek, ev := range v.(map[string]any) {
				out[scimEntSchema+":"+ek] = ev
			}
		default:
			out[k] = v
		}
	}
	return out
}

func TestFakeSCIM(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	post := func(path, body string) int {
		res, err := http.Post(f.base+path, "application/scim+json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if st := post("/Users", `{"userName":"alice","active":true,"name":{"formatted":"A"}}`); st != 201 {
		t.Fatalf("create %d", st)
	}
	if st := post("/Users", `{"userName":"alice"}`); st != 409 {
		t.Fatalf("second create %d", st)
	}
	id, u := f.user("alice")
	if id != "u1" || u["name.formatted"] != "A" || u["active"] != true {
		t.Fatalf("user %s %v", id, u)
	}
	req, _ := http.NewRequest("PATCH", f.base+"/Users/u1", strings.NewReader(`{"Operations":[{"op":"Replace","value":{"active":"False"}},{"op":"replace","path":"displayName","value":"X"}]}`))
	http.DefaultClient.Do(req)
	if _, u = f.user("alice"); u["active"] != false || u["displayName"] != "X" {
		t.Fatalf("patched %v", u)
	}
	f.answer("POST /Users", scimAnswer{status: 400, body: `{"detail":"no"}`})
	if st := post("/Users", `{"userName":"bob"}`); st != 400 {
		t.Fatalf("scripted %d", st)
	}
	if got := f.lines(); len(got) != 4 || got[0] != "POST /Users" || got[2] != "PATCH /Users/u1" {
		t.Fatalf("lines %v", got)
	}
	if filterValue(`userName eq "a\"b"`, "userName") != `a"b` {
		t.Fatal("filterValue")
	}
}

// ---- the IdP side ----

// scimEnv is an IdP without seeded users (besides the admin) and with
// target app pointing at f. mods change the target; more the config.
type scimEnv struct {
	*env
	f    *fakeSCIM
	a    *browser
	csrf string
}

func newSCIMEnv(t *testing.T, f *fakeSCIM, mod func(p *config.ProvisioningSeed), more ...func(*config.Config)) *scimEnv {
	t.Helper()
	e := newEnvCfg(t, scimConfig(f, mod, more...))
	a, csrf := e.signIn("admin", "admin-pass")
	f.forget()
	return &scimEnv{env: e, f: f, a: a, csrf: csrf}
}

func scimConfig(f *fakeSCIM, mod func(p *config.ProvisioningSeed), more ...func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		c.Users = nil
		p := config.ProvisioningSeed{ID: "app", Name: "The app", BaseURL: f.base, Token: "s3cret",
			Deprovision: config.DeprovisionDisable, PatchStyle: config.PatchStandard}
		if mod != nil {
			mod(&p)
		}
		c.Provisioning = []config.ProvisioningSeed{p}
		for _, m := range more {
			m(c)
		}
	}
}

// userForm is the admin form for a stored user, or a new one.
func (s *scimEnv) userForm(name string) url.Values {
	s.t.Helper()
	u, err := s.srv.store.UserByUsername(name)
	if err != nil {
		return url.Values{"csrf": {s.csrf}, "username": {name}, "password": {name + "-pass"}}
	}
	v := url.Values{"csrf": {s.csrf}, "username": {u.Username}, "email": {u.Email}, "name": {u.Name}, "groups": {strings.Join(u.Groups, ", ")}}
	if len(u.Claims) > 0 {
		b, _ := json.Marshal(u.Claims)
		v.Set("claims", string(b))
	}
	if u.Disabled {
		v.Set("disabled", "on")
	}
	if u.Admin {
		v.Set("admin", "on")
	}
	if u.MFA == "required" {
		v.Set("mfa_required", "on")
	}
	return v
}

// createUser creates a user in the admin UI; change adjusts the form.
func (s *scimEnv) createUser(name string, change func(v url.Values)) *http.Response {
	s.t.Helper()
	v := s.userForm(name)
	if change != nil {
		change(v)
	}
	res, _ := s.a.post("/admin/users/new", v)
	if res.StatusCode != 303 {
		s.t.Fatalf("create %s: %d", name, res.StatusCode)
	}
	return res
}

// saveUser changes a user in the admin UI.
func (s *scimEnv) saveUser(name string, change func(v url.Values)) *http.Response {
	s.t.Helper()
	v := s.userForm(name)
	change(v)
	res, _ := s.a.post("/admin/users/"+s.user(name).ID, v)
	if res.StatusCode != 303 {
		s.t.Fatalf("save %s: %d", name, res.StatusCode)
	}
	return res
}

func (s *scimEnv) deleteUser(name string) *http.Response {
	s.t.Helper()
	res, _ := s.a.post("/admin/users/"+s.user(name).ID+"/delete", url.Values{"csrf": {s.csrf}})
	if res.StatusCode != 303 {
		s.t.Fatalf("delete %s: %d", name, res.StatusCode)
	}
	return res
}

// recorded returns the app-side ID recorded for a user ("" for none).
func (s *scimEnv) recorded(userID string) string {
	if r := s.srv.store.Provisioned("app").Users[userID]; r != nil {
		return r.ID
	}
	return ""
}

func wantLines(t *testing.T, f *fakeSCIM, want ...string) {
	t.Helper()
	if got := f.lines(); !slices.Equal(got, want) {
		t.Fatalf("the app received\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// ---- configuration and seeding ----

// Spec: provisioning / Target from the configuration
// Not parallel: it sets an environment variable.
func TestSCIMTargetFromConfiguration(t *testing.T) {
	t.Setenv("SCIM_TOKEN", "s3cret")
	f := newFakeSCIM(t)
	e := newEnvJSON(t, `"provisioning": [{"id": "app", "base_url": "`+f.base+`", "token": "${SCIM_TOKEN}"}],`, func(c *config.Config) { c.Users = nil })
	a, csrf := e.signIn("admin", "admin-pass")
	s := &scimEnv{env: e, f: f, a: a, csrf: csrf}
	s.createUser("alice", nil)
	r := f.received()
	if len(r) == 0 || r[0].Header.Get("Authorization") != "Bearer s3cret" || !strings.HasPrefix(f.base+r[0].Path, f.ts.URL+"/scim/v2/Users") {
		t.Fatalf("requests %v", f.lines())
	}
}

// Spec: provisioning / Edits in the UI survive a restart
// Spec: provisioning / Overwrite mode
func TestSCIMTargetsSeededLikeClients(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.SeedCreate, config.SeedOverwrite} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeSCIM(t)
			dir := filepath.Join(t.TempDir(), "data")
			s := newSCIMEnv(t, f, nil, func(c *config.Config) { c.InMemory, c.DataDir, c.SeedMode = false, dir, mode })
			s.createUser("alice", nil)
			alice := s.user("alice").ID
			id := s.recorded(alice)
			if id == "" {
				t.Fatal("alice was not provisioned")
			}
			tg, _ := s.srv.store.Target("app")
			tg.BaseURL = "http://edited.test/scim"
			if err := s.srv.store.PutTarget(tg, false); err != nil {
				t.Fatal(err)
			}
			s.mustRestart(nil)
			tg, _ = s.srv.store.Target("app")
			want := "http://edited.test/scim"
			if mode == config.SeedOverwrite {
				want = f.base
			}
			if tg.BaseURL != want {
				t.Fatalf("base URL after restart: %s, want %s", tg.BaseURL, want)
			}
			if s.recorded(alice) != id {
				t.Fatalf("recorded ID after restart: %q, want %q", s.recorded(alice), id)
			}
		})
	}
}

// Spec: provisioning / Start sends nothing
func TestSCIMStartSendsNothing(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	dir := filepath.Join(t.TempDir(), "data")
	e := newEnvCfg(t, scimConfig(f, nil, func(c *config.Config) {
		c.InMemory, c.DataDir = false, dir
		c.Users = []config.UserSeed{{Username: "alice", Password: "pw", Groups: []string{"g"}}, {Username: "bob", Password: "pw"}}
	}))
	e.mustRestart(nil)
	e.mustRestart(func(c *config.Config) { c.SeedMode = config.SeedOverwrite })
	wantLines(t, f)
}

// ---- creating users ----

// Spec: provisioning / New user
func TestSCIMNewUser(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", nil)
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users")
	id, _ := f.user("alice")
	if id == "" || s.recorded(s.user("alice").ID) != id {
		t.Fatalf("recorded %q, app has %q", s.recorded(s.user("alice").ID), id)
	}
	for _, r := range f.received() {
		if r.Header.Get("Accept") != "application/scim+json" || r.Header.Get("Authorization") != "Bearer s3cret" {
			t.Errorf("%s: headers %v", r.line(), r.Header)
		}
		if r.Method == "POST" && r.Header.Get("Content-Type") != "application/scim+json" {
			t.Errorf("%s: content type %q", r.line(), r.Header.Get("Content-Type"))
		}
	}
}

// logOf returns the target's log, newest first.
func (s *scimEnv) logOf(target string) []scimLogEntry { return s.srv.scimLog.read(target, 0) }

// Spec: provisioning / User already in the app
func TestSCIMUserAlreadyInApp(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.put("42", map[string]any{"userName": "alice"})
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", func(v url.Values) { v.Set("name", "Alice Smith"); v.Set("email", "alice@example.com") })
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "PATCH /Users/42")
	paths := map[string]any{}
	for _, op := range f.received()[1].ops(t) {
		if op["op"] != "replace" {
			t.Errorf("op %v", op)
		}
		paths[op["path"].(string)] = op["value"]
	}
	for _, p := range []string{"userName", "active", "displayName", "name.formatted", scimEmailPath, "externalId"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("adoption does not replace %s: %v", p, paths)
		}
	}
	if s.recorded(s.user("alice").ID) != "42" {
		t.Fatalf("recorded %q", s.recorded(s.user("alice").ID))
	}
}

// Spec: provisioning / Conflict on create
func TestSCIMConflictOnCreate(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	empty := `{"schemas":["` + scimListSchema + `"],"totalResults":0,"Resources":[]}`
	found := `{"schemas":["` + scimListSchema + `"],"totalResults":1,"Resources":[{"id":"42","userName":"alice"}]}`
	f.answer("GET /Users", scimAnswer{status: 200, body: empty}, scimAnswer{status: 200, body: found})
	f.answer("POST /Users", scimAnswer{status: 409, body: `{"detail":"exists"}`})
	f.put("42", map[string]any{"userName": "alice"})
	s.createUser("alice", nil)
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users", `GET /Users?filter=userName eq "alice"`, "PATCH /Users/42")
	if s.recorded(s.user("alice").ID) != "42" {
		t.Fatalf("recorded %q", s.recorded(s.user("alice").ID))
	}
}

// Spec: provisioning / Create refused
func TestSCIMCreateRefused(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	f.answer("POST /Users", scimAnswer{status: 400, body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"400","scimType":"invalidValue","detail":"email required"}`})
	s.createUser("alice", nil)
	if s.recorded(s.user("alice").ID) != "" {
		t.Fatal("an ID was recorded")
	}
	l := s.logOf("app")
	if len(l) != 2 || l[0].Method != "POST" || l[0].Status != 400 || !strings.Contains(l[0].Response, "email required") {
		t.Fatalf("log %+v", l)
	}
}

// Spec: provisioning / Malformed lookup answer
func TestSCIMMalformedLookup(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{"not JSON": "<html>hi</html>", "not a list": `{"id":"1"}`, "wrong schema": `{"schemas":["x"],"totalResults":0,"Resources":[]}`,
		"resource without id": `{"schemas":["` + scimListSchema + `"],"totalResults":1,"Resources":[{"userName":"alice"}]}`} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSCIM(t)
			s := newSCIMEnv(t, f, nil)
			f.answer("GET /Users", scimAnswer{status: 200, body: body})
			s.createUser("alice", nil)
			wantLines(t, f, `GET /Users?filter=userName eq "alice"`)
			l := s.logOf("app")
			if len(l) != 1 || l[0].Error == "" {
				t.Fatalf("log %+v", l)
			}
		})
	}
}

// ---- the mapping ----

// postBody returns the JSON body of the app's only POST /Users.
func postBody(t *testing.T, f *fakeSCIM) map[string]any {
	t.Helper()
	for _, r := range f.received() {
		if r.Method == "POST" && r.Path == "/Users" {
			return r.json(t)
		}
	}
	t.Fatalf("no POST /Users in %v", f.lines())
	return nil
}

// Spec: provisioning / User resource
func TestSCIMUserResource(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", func(v url.Values) {
		v.Set("name", "Alice Smith")
		v.Set("email", "alice@example.com")
		v.Set("claims", `{"given_name": "Alice", "job_title": "Engineer", "department": "R&D", "employeeNumber": "7"}`)
	})
	got := postBody(t, f)
	want := map[string]any{
		"schemas":  []any{scimUserSchema, scimEntSchema},
		"userName": "alice", "active": true, "displayName": "Alice Smith",
		"name":        map[string]any{"formatted": "Alice Smith", "givenName": "Alice"},
		"title":       "Engineer",
		"emails":      []any{map[string]any{"value": "alice@example.com", "type": "work", "primary": true}},
		"externalId":  "alice",
		scimEntSchema: map[string]any{"department": "R&D", "employeeNumber": "7"},
	}
	if !reflectDeepEqualJSON(got, want) {
		gb, _ := json.MarshalIndent(got, "", " ")
		t.Fatalf("POST body\n%s", gb)
	}
}

func reflectDeepEqualJSON(a, b any) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// Spec: provisioning / Entra mode external ID
func TestSCIMEntraExternalID(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ExternalID = config.ExternalIDObjectID }, withTenant)
	s.createUser("alice", nil)
	oid := s.apiTestTokenOID("alice")
	if got := postBody(t, f)["externalId"]; got != oid || oid == "" || oid == s.user("alice").ID {
		t.Fatalf("externalId %v, oid %v", got, oid)
	}
}

// apiTestTokenOID returns the oid claim of an ID token for the user.
func (s *scimEnv) apiTestTokenOID(user string) string {
	b := s.browser()
	_, body := b.follow(b.get("/authorize?client_id=web&response_type=code&scope=openid&redirect_uri=http://app.test/cb"))
	res, _ := b.follow(b.password(body, user, user+"-pass"))
	_, tok := s.token(url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(s.t, res).Get("code")}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	oid, _ := s.idClaims(tok["id_token"].(string))["oid"].(string)
	return oid
}

// Spec: provisioning / Claims that are not strings
func TestSCIMClaimsNotStrings(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", func(v url.Values) {
		v.Set("claims", `{"department": 5, "division": "North", "family_name": ["x"], "costCenter": true, "job_title": true}`)
	})
	got := postBody(t, f)
	if ent, _ := got[scimEntSchema].(map[string]any); len(ent) != 1 || ent["division"] != "North" {
		t.Fatalf("enterprise extension %v", got[scimEntSchema])
	}
	if _, ok := got["name"]; ok {
		t.Fatalf("name %v", got["name"])
	}
	if _, ok := got["title"]; ok {
		t.Fatalf("title %v", got["title"])
	}
	if id, _ := f.user("alice"); id == "" {
		t.Fatal("alice was not created")
	}
}

// The mapping of a full user, compared with a golden resource.
func TestSCIMMappingGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := &store.User{ID: "u-1", Username: "alice", Name: "Alice Smith", Email: "alice@example.com", Disabled: true,
		Claims: map[string]any{"given_name": "Alice", "family_name": "Smith", "employeeNumber": "7", "department": "R&D",
			"costCenter": "CC1", "organization": "Org", "division": "Div", "job_title": "Engineer", "manager": "bob", "other": "x"}}
	got, _ := json.Marshal(scimUserResource(e.srv.scimValues(u, &store.ProvisioningTarget{}, "m-7")))
	const golden = `{"active":false,"displayName":"Alice Smith","emails":[{"primary":true,"type":"work","value":"alice@example.com"}],"externalId":"alice",` +
		`"name":{"familyName":"Smith","formatted":"Alice Smith","givenName":"Alice"},"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"title":"Engineer",` +
		`"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"costCenter":"CC1","department":"R\u0026D","division":"Div","employeeNumber":"7","manager":{"value":"m-7"},"organization":"Org"},"userName":"alice"}`
	if string(got) != golden {
		t.Fatalf("resource\n%s\nwant\n%s", got, golden)
	}
	// Empty values are left out.
	got, _ = json.Marshal(scimUserResource(e.srv.scimValues(&store.User{ID: "u-2", Username: "bob"}, &store.ProvisioningTarget{}, "")))
	if string(got) != `{"active":true,"externalId":"bob","schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"userName":"bob"}` {
		t.Fatalf("minimal resource %s", got)
	}
}

// ---- changes ----

// provisioned creates alice in the admin UI with a name and an email, and
// forgets the requests that made her.
func (s *scimEnv) provisioned(name string, change func(v url.Values)) string {
	s.t.Helper()
	s.createUser(name, func(v url.Values) {
		v.Set("name", "Alice")
		v.Set("email", name+"@example.com")
		if change != nil {
			change(v)
		}
	})
	id := s.recorded(s.user(name).ID)
	if id == "" {
		s.t.Fatalf("%s was not provisioned: %v", name, s.f.lines())
	}
	s.f.forget()
	return id
}

// opsOf returns the operations of the i-th request as "op path=value".
func opsOf(t *testing.T, r scimReq) []string {
	t.Helper()
	var out []string
	for _, o := range r.ops(t) {
		s := fmt.Sprint(o["op"]) + " " + fmt.Sprint(o["path"])
		if v, ok := o["value"]; ok {
			b, _ := json.Marshal(v)
			s += "=" + string(b)
		}
		out = append(out, s)
	}
	return out
}

func wantOps(t *testing.T, r scimReq, want ...string) {
	t.Helper()
	if got := opsOf(t, r); !slices.Equal(got, want) {
		t.Fatalf("%s operations\n  %s\nwant\n  %s", r.line(), strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Spec: provisioning / Profile changed
func TestSCIMProfileChanged(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	id := s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	wantLines(t, f, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `replace displayName="Alice Smith"`, `replace name.formatted="Alice Smith"`)
	// Nothing differs any more.
	f.forget()
	s.saveUser("alice", func(v url.Values) {})
	wantLines(t, f)
}

// Spec: provisioning / Unmapped change
func TestSCIMUnmappedChange(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("password", "new-password-1") })
	b, csrf := s.signIn("alice", "new-password-1")
	if res, _ := b.post("/account/password", url.Values{"csrf": {csrf}, "current": {"new-password-1"}, "new": {"another-pass-2"}, "confirm": {"another-pass-2"}}); res.StatusCode != 303 {
		t.Fatalf("password change %d", res.StatusCode)
	}
	s.saveUser("alice", func(v url.Values) { v.Set("mfa_required", "on") })
	wantLines(t, f)
}

// Spec: provisioning / Renamed
func TestSCIMRenamed(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.idFor["alice"] = "42"
	s := newSCIMEnv(t, f, nil)
	s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("username", "alice2") })
	wantLines(t, f, "PATCH /Users/42")
	// The mail nickname, the default externalId, follows the username.
	wantOps(t, f.received()[0], `replace userName="alice2"`, `replace externalId="alice2"`)
}

// Spec: provisioning / Email cleared
func TestSCIMEmailCleared(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	id := s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("email", "") })
	wantLines(t, f, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `remove emails[type eq "work"]`)
	s.saveUser("alice", func(v url.Values) { v.Set("email", "new@example.com") })
	wantOps(t, f.received()[1], `replace `+scimEmailPath+`="new@example.com"`)
}

// Spec: provisioning / Gone from the app
func TestSCIMGoneFromApp(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	old := s.provisioned("alice", nil)
	f.mu.Lock()
	delete(f.users, old)
	f.mu.Unlock()
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	wantLines(t, f, "PATCH /Users/"+old, `GET /Users?filter=userName eq "alice"`, "POST /Users")
	id, u := f.user("alice")
	if id == "" || id == old || s.recorded(s.user("alice").ID) != id || u["displayName"] != "Alice Smith" {
		t.Fatalf("recorded %q, app has %q %v", s.recorded(s.user("alice").ID), id, u)
	}
}

// ---- deprovisioning ----

// Spec: provisioning / Disabled and enabled
func TestSCIMDisabledAndEnabled(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	id := s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("disabled", "on") })
	s.saveUser("alice", func(v url.Values) { v.Del("disabled") })
	wantLines(t, f, "PATCH /Users/"+id, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `replace active=false`)
	wantOps(t, f.received()[1], `replace active=true`)
}

// Spec: provisioning / Deleted with disable
func TestSCIMDeletedWithDisable(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	id := s.provisioned("alice", nil)
	alice := s.user("alice").ID
	s.deleteUser("alice")
	wantLines(t, f, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `replace active=false`)
	if s.recorded(alice) != "" {
		t.Fatal("the record of the deleted user was kept")
	}
}

// Spec: provisioning / Deleted with delete
func TestSCIMDeletedWithDelete(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.idFor["alice"] = "42"
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Deprovision = config.DeprovisionDelete })
	s.provisioned("alice", nil)
	alice := s.user("alice").ID
	s.deleteUser("alice")
	wantLines(t, f, "DELETE /Users/42")
	if s.recorded(alice) != "" {
		t.Fatal("the ID is still recorded")
	}
	if id, _ := f.user("alice"); id != "" {
		t.Fatal("the app still has alice")
	}
}

// Spec: provisioning / Already gone
func TestSCIMAlreadyGone(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Deprovision = config.DeprovisionDelete })
	id := s.provisioned("alice", nil)
	alice := s.user("alice").ID
	f.answer("DELETE /Users/"+id, scimAnswer{status: 404, body: `{"detail":"gone"}`})
	res := s.deleteUser("alice")
	if loc := res.Header.Get("Location"); loc != "/admin/users?msg=deleted" {
		t.Fatalf("redirect %s", loc)
	}
	if l := s.logOf("app"); l[0].Method != "DELETE" || l[0].Status != 404 || !l[0].OK() {
		t.Fatalf("log %+v", l[0])
	}
	if s.recorded(alice) != "" {
		t.Fatal("the ID is still recorded")
	}
}

// ---- scope ----

// Spec: provisioning / User out of scope
func TestSCIMUserOutOfScope(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ScopeGroups = []string{"app-users"} })
	s.createUser("carol", nil)
	s.createUser("dave", func(v url.Values) { v.Set("groups", "other") })
	wantLines(t, f)
}

// Spec: provisioning / User enters and leaves scope
func TestSCIMUserEntersAndLeavesScope(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ScopeGroups = []string{"app-users"} })
	s.createUser("carol", nil)
	s.saveUser("carol", func(v url.Values) { v.Set("groups", "app-users, x") })
	s.saveUser("carol", func(v url.Values) { v.Set("groups", "x") })
	id, _ := f.user("carol")
	wantLines(t, f, `GET /Users?filter=userName eq "carol"`, "POST /Users", "PATCH /Users/"+id)
	wantOps(t, f.received()[2], `replace active=false`)
	// Out of scope, a change sends nothing; back in scope she is enabled.
	f.forget()
	s.saveUser("carol", func(v url.Values) { v.Set("name", "Carol") })
	wantLines(t, f)
	s.saveUser("carol", func(v url.Values) { v.Set("groups", "app-users") })
	wantLines(t, f, "PATCH /Users/"+id)
	wantOps(t, f.received()[0], `replace active=true`, `replace displayName="Carol"`, `replace name.formatted="Carol"`)
}

// Out of scope with delete, the user is deleted and created again on the
// way back.
func TestSCIMLeavesScopeWithDelete(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) {
		p.ScopeGroups, p.Deprovision = []string{"app-users"}, config.DeprovisionDelete
	})
	s.createUser("carol", func(v url.Values) { v.Set("groups", "app-users") })
	id, _ := f.user("carol")
	f.forget()
	s.saveUser("carol", func(v url.Values) { v.Set("groups", "") })
	wantLines(t, f, "DELETE /Users/"+id)
	if s.recorded(s.user("carol").ID) != "" {
		t.Fatal("ID still recorded")
	}
}

// ---- groups ----

func withGroups(p *config.ProvisioningSeed) { p.ProvisionGroups = true }

// Spec: provisioning / Group created with its member
func TestSCIMGroupCreatedWithMember(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	uid, _ := f.user("alice")
	gid, g := f.group("admins")
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users",
		`GET /Groups?excludedAttributes=members&filter=displayName eq "admins"`, "POST /Groups", "PATCH /Groups/"+gid)
	r := f.received()
	if body := r[3].json(t); !reflectDeepEqualJSON(body, map[string]any{"displayName": "admins", "externalId": "admins", "schemas": []any{scimGroupSchema}}) {
		t.Fatalf("POST /Groups body %v", body)
	}
	wantOps(t, r[4], `add members=[{"value":"`+uid+`"}]`)
	if g == nil || !slices.Equal(g.Members, []string{uid}) || g.ExternalID != "admins" {
		t.Fatalf("group %+v", g)
	}
	rec := s.srv.store.Provisioned("app").Groups["admins"]
	if rec == nil || rec.ID != gid || rec.Members[s.user("alice").ID] != uid {
		t.Fatalf("group record %+v", rec)
	}
	// A second member: no lookup, one PATCH.
	f.forget()
	s.createUser("bob", func(v url.Values) { v.Set("groups", "admins") })
	bid, _ := f.user("bob")
	wantLines(t, f, `GET /Users?filter=userName eq "bob"`, "POST /Users", "PATCH /Groups/"+gid)
	wantOps(t, f.received()[2], `add members=[{"value":"`+bid+`"}]`)
}

// An existing group in the app is adopted after the lookup.
func TestSCIMGroupAlreadyInApp(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.groups["g9"] = &fakeGroup{DisplayName: "admins"}
	s := newSCIMEnv(t, f, withGroups)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users",
		`GET /Groups?excludedAttributes=members&filter=displayName eq "admins"`, "PATCH /Groups/g9")
}

// Spec: provisioning / Member removed
func TestSCIMMemberRemoved(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups)
	s.createUser("bob", func(v url.Values) { v.Set("groups", "admins, eng") })
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins, eng") })
	uid, _ := f.user("alice")
	bid, _ := f.user("bob")
	gid, _ := f.group("admins")
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("groups", "eng") })
	wantLines(t, f, "PATCH /Groups/"+gid)
	wantOps(t, f.received()[0], `remove members[value eq "`+uid+`"]`)
	if _, g := f.group("admins"); g == nil || !slices.Equal(g.Members, []string{bid}) {
		t.Fatalf("group %+v", g)
	}
	// Deleting the user removes her from her remaining group; bob still
	// has it, so no group is deleted.
	f.forget()
	eid, _ := f.group("eng")
	s.deleteUser("alice")
	wantLines(t, f, "PATCH /Users/"+uid, "PATCH /Groups/"+eid)
	for _, r := range f.received() {
		if r.Method == "DELETE" {
			t.Fatalf("deleted %s", r.Path)
		}
	}
}

// Spec: provisioning / Groups off
func TestSCIMGroupsOff(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	for _, r := range f.received() {
		if strings.HasPrefix(r.Path, "/Groups") {
			t.Fatalf("request %s", r.line())
		}
	}
}

// With scope groups, only those groups are provisioned.
func TestSCIMGroupsInScopeOnly(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ProvisionGroups, p.ScopeGroups = true, []string{"app-users"} })
	s.createUser("alice", func(v url.Values) { v.Set("groups", "app-users, other") })
	for _, r := range f.received() {
		if strings.Contains(r.line(), "other") {
			t.Fatalf("request %s", r.line())
		}
	}
	if gid, _ := f.group("app-users"); gid == "" {
		t.Fatal("app-users was not created")
	}
}

// ---- PATCH styles ----

func rawOps(t *testing.T, r scimReq) string {
	t.Helper()
	var m struct{ Operations json.RawMessage }
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatal(err)
	}
	return string(m.Operations)
}

// Spec: provisioning / Standard style
func TestSCIMStandardStyle(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.idFor["alice"] = "42"
	s := newSCIMEnv(t, f, withGroups)
	// bob keeps admins, so it is not deleted when alice leaves it.
	s.createUser("bob", func(v url.Values) { v.Set("groups", "admins") })
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	gid, _ := f.group("admins")
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("disabled", "on") })
	s.saveUser("alice", func(v url.Values) { v.Set("groups", "") })
	wantLines(t, f, "PATCH /Users/42", "PATCH /Groups/"+gid)
	r := f.received()
	if got := rawOps(t, r[0]); got != `[{"op":"replace","path":"active","value":false}]` {
		t.Fatalf("user PATCH %s", got)
	}
	if got := rawOps(t, r[1]); got != `[{"op":"remove","path":"members[value eq \"42\"]"}]` {
		t.Fatalf("group PATCH %s", got)
	}
}

// Spec: provisioning / Entra style
func TestSCIMEntraStyle(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.idFor["alice"] = "42"
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ProvisionGroups, p.PatchStyle = true, config.PatchEntra })
	// bob keeps admins, so it is not deleted when alice leaves it.
	s.createUser("bob", func(v url.Values) { v.Set("groups", "admins") })
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	gid, _ := f.group("admins")
	r := f.received()
	if got := rawOps(t, r[len(r)-1]); got != `[{"op":"Add","path":"members","value":[{"value":"42"}]}]` {
		t.Fatalf("group add %s", got)
	}
	f.forget()
	s.saveUser("alice", func(v url.Values) { v.Set("username", "alice2"); v.Set("disabled", "on") })
	s.saveUser("alice2", func(v url.Values) { v.Set("groups", ""); v.Set("email", "a@example.com") })
	wantLines(t, f, "PATCH /Users/42", "PATCH /Users/42", "PATCH /Groups/"+gid)
	r = f.received()
	if got := rawOps(t, r[0]); got != `[{"op":"Replace","path":"userName","value":"alice2"},{"op":"Replace","path":"active","value":"False"},{"op":"Replace","path":"externalId","value":"alice2"}]` {
		t.Fatalf("user PATCH %s", got)
	}
	if got := rawOps(t, r[1]); got != `[{"op":"Add","path":"emails[type eq \"work\"].value","value":"a@example.com"}]` {
		t.Fatalf("user PATCH adding an attribute %s", got)
	}
	if got := rawOps(t, r[2]); got != `[{"op":"Remove","path":"members","value":[{"value":"42"}]}]` {
		t.Fatalf("group PATCH %s", got)
	}
	if _, u := f.user("alice2"); u["active"] != false {
		t.Fatalf("app user %v", u)
	}
}

// ---- delivery ----

// Spec: provisioning / Done when the page returns
func TestSCIMDoneWhenPageReturns(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	f.answer("POST /Users", scimAnswer{status: 201, body: `{"id":"slow-1"}`, delay: 300 * time.Millisecond})
	res := s.createUser("alice", nil)
	if !strings.Contains(res.Header.Get("Location"), "msg=created") {
		t.Fatalf("redirect %s", res.Header.Get("Location"))
	}
	if !slices.Contains(f.lines(), "POST /Users") || s.recorded(s.user("alice").ID) != "slow-1" {
		t.Fatalf("when the redirect arrived the app had %v", f.lines())
	}
}

// Spec: provisioning / Slow app
func TestSCIMSlowApp(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	s.srv.scimTimeout.Store(int64(200 * time.Millisecond))
	f.answer("GET /Users", scimAnswer{status: 200, delay: 3 * time.Second})
	start := time.Now()
	res := s.createUser("alice", func(v url.Values) { v.Set("name", "Alice") })
	if time.Since(start) > 2*time.Second {
		t.Fatalf("the save took %s", time.Since(start))
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Query().Get("msg") != "saved-provisioning-failed" || loc.Query().Get("failed") != "app" {
		t.Fatalf("redirect %s", loc)
	}
	if s.user("alice").Name != "Alice" {
		t.Fatal("the change was not saved")
	}
	if l := s.logOf("app"); len(l) != 1 || l[0].Status != 0 || !strings.Contains(l[0].Error, "Timeout") {
		t.Fatalf("log %+v", l)
	}
}

// A run stops sending to a target after a transport error, so an
// unreachable app costs one timeout.
func TestSCIMStopsAfterTransportError(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups)
	// bob keeps admins, so alice leaving it is a PATCH.
	s.createUser("bob", func(v url.Values) { v.Set("groups", "admins") })
	id := s.provisioned("alice", func(v url.Values) { v.Set("groups", "admins") })
	s.srv.scimTimeout.Store(int64(200 * time.Millisecond))
	f.answer("PATCH /Users/"+id, scimAnswer{status: 200, delay: 3 * time.Second})
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith"); v.Set("groups", "") })
	wantLines(t, f, "PATCH /Users/"+id)
	l := s.logOf("app")
	if len(l) < 2 || l[0].Method != "PATCH" || !strings.HasPrefix(l[0].Path, "/Groups/") || !strings.Contains(l[0].Error, "not sent") || l[1].Status != 0 {
		t.Fatalf("log %+v", l)
	}
}

// Spec: provisioning / Redirect not followed
func TestSCIMRedirectNotFollowed(t *testing.T) {
	t.Parallel()
	other := newFakeSCIM(t)
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	f.answer("POST /Users", scimAnswer{status: 307, redirect: other.base + "/Users"})
	res := s.createUser("alice", nil)
	if len(other.received()) != 0 {
		t.Fatalf("the other URL received %v", other.lines())
	}
	if l := s.logOf("app"); l[0].Status != 307 || l[0].OK() {
		t.Fatalf("log %+v", l[0])
	}
	if !strings.Contains(res.Header.Get("Location"), "saved-provisioning-failed") {
		t.Fatalf("redirect %s", res.Header.Get("Location"))
	}
}

// ---- requests stay under the base URL ----

// Spec: provisioning / Hostile ID
func TestSCIMHostileID(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.idFor["alice"] = "../../admin?x=1"
	s := newSCIMEnv(t, f, nil)
	s.provisioned("alice", nil)
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	wantLines(t, f, "PATCH /Users/..%2F..%2Fadmin%3Fx=1")
	if r := f.received()[0]; len(r.Query) != 0 {
		t.Fatalf("query %v", r.Query)
	}
}

// Spec: provisioning / Missing ID
func TestSCIMMissingID(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	f.answer("POST /Users", scimAnswer{status: 201, body: `{"userName":"alice"}`})
	s.createUser("alice", nil)
	if s.recorded(s.user("alice").ID) != "" {
		t.Fatal("something was recorded")
	}
	if l := s.logOf("app"); l[0].Status != 201 || !strings.Contains(l[0].Error, "no id") {
		t.Fatalf("log %+v", l[0])
	}
}

// Spec: provisioning / Token kept secret
// The log and the server log; the pages are checked in
// TestAdminProvisioningTokenKept.
func TestSCIMTokenKeptSecret(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	var logBuf syncBuffer
	e := newEnvLog(t, "", scimConfig(f, withGroups), slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	a, csrf := e.signIn("admin", "admin-pass")
	s := &scimEnv{env: e, f: f, a: a, csrf: csrf}
	s.createUser("alice", func(v url.Values) { v.Set("groups", "admins") })
	f.answer("PATCH /Users/u1", scimAnswer{status: 500, body: `{"detail":"boom"}`})
	s.saveUser("alice", func(v url.Values) { v.Set("name", "A") })
	s.srv.scimTimeout.Store(int64(100 * time.Millisecond))
	f.answer("PATCH /Users/u1", scimAnswer{status: 200, delay: time.Second})
	s.saveUser("alice", func(v url.Values) { v.Set("name", "B") })
	if len(f.received()) < 5 {
		t.Fatalf("requests %v", f.lines())
	}
	b, _ := json.Marshal(s.logOf("app"))
	if strings.Contains(string(b), "s3cret") {
		t.Fatalf("the provisioning log holds the token: %s", b)
	}
	if strings.Contains(logBuf.String(), "s3cret") || !strings.Contains(logBuf.String(), "SCIM") {
		t.Fatalf("server log:\n%s", logBuf.String())
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// ---- faults ----

// Spec: provisioning / Wrong token
func TestSCIMWrongToken(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	f.token = "s3cret"
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Fault = config.SCIMWrongToken })
	s.createUser("alice", nil)
	r := f.received()
	if len(r) != 1 || !strings.HasPrefix(r[0].Header.Get("Authorization"), "Bearer ") || r[0].Header.Get("Authorization") == "Bearer s3cret" {
		t.Fatalf("requests %v %v", f.lines(), r[0].Header)
	}
	if l := s.logOf("app"); l[0].Status != 401 || l[0].OK() {
		t.Fatalf("log %+v", l[0])
	}
	// Without a token the fault still sends one.
	f2 := newFakeSCIM(t)
	s2 := newSCIMEnv(t, f2, func(p *config.ProvisioningSeed) { p.Fault, p.Token = config.SCIMWrongToken, "" })
	s2.createUser("alice", nil)
	if h := f2.received()[0].Header.Get("Authorization"); !strings.HasPrefix(h, "Bearer ") || len(h) < 10 {
		t.Fatalf("authorization %q", h)
	}
	// Without the fault, the token is accepted.
	f3 := newFakeSCIM(t)
	f3.token = "s3cret"
	s3 := newSCIMEnv(t, f3, nil)
	s3.createUser("alice", nil)
	if id, _ := f3.user("alice"); id == "" {
		t.Fatalf("not created: %v", s3.logOf("app"))
	}
}

// Spec: provisioning / No token
func TestSCIMNoToken(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Fault = config.SCIMNoToken })
	s.createUser("alice", nil)
	for _, r := range f.received() {
		if _, ok := r.Header["Authorization"]; ok {
			t.Fatalf("%s has Authorization", r.line())
		}
	}
	// No token configured: no header either.
	f2 := newFakeSCIM(t)
	s2 := newSCIMEnv(t, f2, func(p *config.ProvisioningSeed) { p.Token = "" })
	s2.createUser("alice", nil)
	if _, ok := f2.received()[0].Header["Authorization"]; ok {
		t.Fatal("Authorization without a token")
	}
}

// ---- full sync, on demand ----

// seededUsers are configured users, so a target sees them only through a
// sync.
func seededUsers(c *config.Config) {
	c.Users = []config.UserSeed{
		{Username: "alice", Password: "alice-pass", Name: "Alice", Groups: []string{"admins"}},
		{Username: "bob", Password: "bob-pass", Disabled: true},
		{Username: "carol", Password: "carol-pass", Email: "carol@example.com"},
	}
}

func (s *scimEnv) sync(restart bool) scimOutcome {
	s.t.Helper()
	out, err := s.srv.syncTarget(context.Background(), "app", restart)
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

// Spec: provisioning / Initial sync
// Spec: provisioning / Disabled user never created
func TestSCIMInitialSync(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, withGroups, seededUsers)
	out := s.sync(false)
	aid, _ := f.user("alice")
	gid, _ := f.group("admins")
	// The configured admin is a user like any other.
	wantLines(t, f, `GET /Users?filter=userName eq "admin"`, "POST /Users", `GET /Users?filter=userName eq "alice"`, "POST /Users",
		`GET /Users?filter=userName eq "carol"`, "POST /Users",
		`GET /Groups?excludedAttributes=members&filter=displayName eq "admins"`, "POST /Groups", "PATCH /Groups/"+gid)
	if out.Succeeded != 9 || out.Failed != 0 || out.Target != "app" {
		t.Fatalf("outcome %+v", out)
	}
	if aid == "" {
		t.Fatal("alice not created")
	}
	if l := s.logOf("app"); l[0].Trigger != "full sync" {
		t.Fatalf("trigger %q", l[0].Trigger)
	}
	f.forget()
	if out := s.sync(false); out.Succeeded+out.Failed != 0 {
		t.Fatalf("second sync %+v", out)
	}
	wantLines(t, f)
}

// A full sync also deprovisions recorded users that are gone from IdPify.
func TestSCIMSyncDeprovisionsGoneUsers(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	s.sync(false)
	cid, _ := f.user("carol")
	carol := s.user("carol").ID
	// carol leaves IdPify while the target is switched off.
	s.setEnabled(false)
	s.deleteUser("carol")
	s.setEnabled(true)
	f.forget()
	s.sync(false)
	wantLines(t, f, "PATCH /Users/"+cid)
	if s.recorded(carol) != "" {
		t.Fatal("still recorded")
	}
}

// Spec: provisioning / Restart
func TestSCIMRestart(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	s.sync(false)
	aid, _ := f.user("alice")
	cid, _ := f.user("carol")
	mid, _ := f.user("admin")
	f.forget()
	s.sync(true)
	wantLines(t, f, `GET /Users?filter=userName eq "admin"`, "PATCH /Users/"+mid, `GET /Users?filter=userName eq "alice"`, "PATCH /Users/"+aid, `GET /Users?filter=userName eq "carol"`, "PATCH /Users/"+cid)
	if l := s.logOf("app"); l[0].Trigger != "restart" {
		t.Fatalf("trigger %q", l[0].Trigger)
	}
	if len(f.users) != 3 {
		t.Fatalf("app users %v", f.users)
	}
}

// Spec: provisioning / On demand
func TestSCIMOnDemand(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	out, err := s.srv.provisionOnDemand(context.Background(), "app", "alice")
	if err != nil || out.Succeeded != 2 {
		t.Fatalf("%+v %v", out, err)
	}
	wantLines(t, f, `GET /Users?filter=userName eq "alice"`, "POST /Users")
	if l := s.logOf("app"); l[0].Trigger != "on demand" {
		t.Fatalf("trigger %q", l[0].Trigger)
	}
	if _, err := s.srv.provisionOnDemand(context.Background(), "app", "nobody"); err != errNoUser {
		t.Fatalf("unknown user: %v", err)
	}
	if _, err := s.srv.provisionOnDemand(context.Background(), "nope", "alice"); err == nil {
		t.Fatal("unknown target accepted")
	}
}

// Spec: provisioning / Deprovisioned on demand
func TestSCIMDeprovisionedOnDemand(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, func(c *config.Config) {
		c.Users = []config.UserSeed{{Username: "alice", Password: "alice-pass"}, {Username: "bob", Password: "bob-pass"}}
	})
	s.sync(false)
	aid, _ := f.user("alice")
	f.forget()
	out, err := s.srv.deprovisionOnDemand(context.Background(), "app", "alice")
	if err != nil || out.Succeeded != 1 || out.Failed != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	wantLines(t, f, "PATCH /Users/"+aid)
	wantOps(t, f.received()[0], "replace active=false")
	if s.user("alice").Disabled {
		t.Fatal("alice was disabled in IdPify")
	}
	// The next sync enables her again.
	f.forget()
	s.sync(false)
	wantLines(t, f, "PATCH /Users/"+aid)
	wantOps(t, f.received()[0], "replace active=true")
	if _, err := s.srv.deprovisionOnDemand(context.Background(), "app", "nobody"); err != errNoUser {
		t.Fatalf("unknown user: %v", err)
	}
}

// Spec: provisioning / Deprovisioned on demand with delete
func TestSCIMDeprovisionedOnDemandWithDelete(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.Deprovision = config.DeprovisionDelete }, seededUsers)
	s.srv.provisionOnDemand(context.Background(), "app", "alice")
	aid, _ := f.user("alice")
	f.forget()
	if _, err := s.srv.deprovisionOnDemand(context.Background(), "app", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.srv.provisionOnDemand(context.Background(), "app", "alice"); err != nil {
		t.Fatal(err)
	}
	wantLines(t, f, "DELETE /Users/"+aid, `GET /Users?filter=userName eq "alice"`, "POST /Users")
}

// ---- switched off ----

func (s *scimEnv) setEnabled(on bool) {
	s.t.Helper()
	tg, err := s.srv.store.Target("app")
	if err != nil {
		s.t.Fatal(err)
	}
	tg.Disabled = !on
	if err := s.srv.store.PutTarget(tg, false); err != nil {
		s.t.Fatal(err)
	}
}

// Spec: provisioning / Changes while switched off
// Spec: provisioning / Switched on again
func TestSCIMSwitchedOff(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	aid := s.provisioned("alice", nil)
	s.setEnabled(false)
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	s.createUser("carol", nil)
	s.deleteUser("alice")
	s.createUser("alice", nil)
	wantLines(t, f)
	if len(s.logOf("app")) != 2 {
		t.Fatal("the log changed while switched off")
	}
	s.setEnabled(true)
	wantLines(t, f)
	f.forget()
	s.saveUser("carol", func(v url.Values) { v.Set("name", "Carol") })
	wantLines(t, f, `GET /Users?filter=userName eq "carol"`, "POST /Users")
	f.forget()
	s.sync(false)
	// The deleted alice is disabled, the new alice adopted by lookup.
	if got := f.lines(); !slices.Contains(got, "PATCH /Users/"+aid) || !slices.Contains(got, `GET /Users?filter=userName eq "alice"`) {
		t.Fatalf("sync sent %v", got)
	}
}

// Changes made while a target was off are sent by the next sync.
func TestSCIMSwitchedOnAgainSync(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	aid := s.provisioned("alice", nil)
	s.setEnabled(false)
	s.saveUser("alice", func(v url.Values) { v.Set("name", "Alice Smith") })
	s.createUser("carol", nil)
	s.setEnabled(true)
	s.sync(false)
	wantLines(t, f, `GET /Users?filter=userName eq "admin"`, "POST /Users", "PATCH /Users/"+aid, `GET /Users?filter=userName eq "carol"`, "POST /Users")
	wantOps(t, f.received()[2], `replace displayName="Alice Smith"`, `replace name.formatted="Alice Smith"`)
}

// Spec: provisioning / Sync of a switched-off target
func TestSCIMSyncOfSwitchedOffTarget(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	s.setEnabled(false)
	if _, err := s.srv.syncTarget(context.Background(), "app", false); err != errTargetOff {
		t.Fatalf("sync: %v", err)
	}
	if _, err := s.srv.syncTarget(context.Background(), "app", true); err != errTargetOff {
		t.Fatalf("restart: %v", err)
	}
	if _, err := s.srv.provisionOnDemand(context.Background(), "app", "alice"); err != errTargetOff {
		t.Fatalf("on demand: %v", err)
	}
	if _, err := s.srv.deprovisionOnDemand(context.Background(), "app", "alice"); err != errTargetOff {
		t.Fatalf("deprovision on demand: %v", err)
	}
	wantLines(t, f)
}

// ---- the log ----

// Spec: provisioning / Log entry
func TestSCIMLogEntry(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil)
	before := time.Now().Add(-time.Second)
	s.createUser("alice", nil)
	l := s.logOf("app")
	if len(l) != 2 || l[1].Method != "GET" || l[1].Path != "/Users?filter=userName+eq+%22alice%22" || l[1].Status != 200 {
		t.Fatalf("log %+v", l)
	}
	p := l[0]
	if p.Trigger != "user created" || p.Method != "POST" || p.Path != "/Users" || p.Status != 201 || p.Seq <= l[1].Seq || p.Time.Before(before) || !p.OK() {
		t.Fatalf("POST entry %+v", p)
	}
	if !strings.Contains(p.Request, `"userName":"alice"`) || !strings.Contains(p.Response, `"id":"u1"`) {
		t.Fatalf("bodies %q %q", p.Request, p.Response)
	}
	// The answer is cut to 1 KiB.
	f.answer("PATCH /Users/u1", scimAnswer{status: 200, body: strings.Repeat("x", 5000)})
	s.saveUser("alice", func(v url.Values) { v.Set("name", "A") })
	if r := s.logOf("app")[0].Response; len(r) != 1024 {
		t.Fatalf("excerpt of %d bytes", len(r))
	}
}

// Spec: provisioning / Log is capped
func TestSCIMLogCapped(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, func(p *config.ProvisioningSeed) { p.ScopeGroups = []string{"g"} },
		func(c *config.Config) {
			c.Users = []config.UserSeed{{Username: "alice", Password: "pw", Groups: []string{"g"}}}
		})
	for range 125 {
		s.sync(true) // a lookup and a PATCH each
	}
	if n := len(f.received()); n != 250 {
		t.Fatalf("%d requests", n)
	}
	l := s.logOf("app")
	if len(l) != 200 {
		t.Fatalf("log holds %d", len(l))
	}
	if l[0].Seq-l[199].Seq != 199 || l[0].Seq < 250 {
		t.Fatalf("not the newest: %d..%d", l[199].Seq, l[0].Seq)
	}
	if got := s.srv.scimLog.read("app", l[0].Seq-3); len(got) != 3 {
		t.Fatalf("after: %d", len(got))
	}
}

// ---- reset and deletion ----

// Spec: provisioning / Reset
func TestSCIMReset(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers, withAPI)
	s.sync(false)
	f.forget()
	if st, body := s.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset %d %s", st, body)
	}
	wantLines(t, f)
	if len(s.logOf("app")) != 0 || len(s.srv.store.Provisioned("app").Users) != 0 {
		t.Fatal("log or records survived the reset")
	}
	s.sync(false)
	aid, _ := f.user("alice")
	cid, _ := f.user("carol")
	mid, _ := f.user("admin")
	wantLines(t, f, `GET /Users?filter=userName eq "admin"`, "PATCH /Users/"+mid, `GET /Users?filter=userName eq "alice"`, "PATCH /Users/"+aid, `GET /Users?filter=userName eq "carol"`, "PATCH /Users/"+cid)
}

// Spec: provisioning / Target deleted (provisioning)
func TestSCIMTargetDeleted(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, seededUsers)
	s.sync(false)
	f.forget()
	res, _ := s.a.post("/admin/provisioning/app/delete", url.Values{"csrf": {s.csrf}})
	if res.StatusCode != 303 {
		t.Fatalf("delete %d", res.StatusCode)
	}
	wantLines(t, f)
	if len(s.srv.store.Provisioned("app").Users) != 0 || len(s.logOf("app")) != 0 {
		t.Fatal("records or log kept")
	}
	// A new target with the same ID starts empty.
	if err := s.srv.store.PutTarget(&store.ProvisioningTarget{ID: "app", BaseURL: f.base, Deprovision: "disable", PatchStyle: "standard"}, true); err != nil {
		t.Fatal(err)
	}
	s.sync(false)
	if !slices.Contains(f.lines(), `GET /Users?filter=userName eq "alice"`) {
		t.Fatalf("sync after re-creating %v", f.lines())
	}
}
