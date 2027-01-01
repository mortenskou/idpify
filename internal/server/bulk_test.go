package server

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Bulk users and the hashing cost (openspec change bulk-users).

// iterOf is the iteration count a stored hash records.
func iterOf(hash string) string { return strings.Split(hash, "$")[1] }

// withCost sets password_hashing.iterations (1500, unlike the 1000 the
// tests hash with otherwise).
func withCost(c *config.Config) { c.PasswordHashing = &config.PasswordHashing{Iterations: 1500} }

// Spec: operation / Lower cost
func TestHashingCost(t *testing.T) {
	t.Parallel()
	var log bytes.Buffer
	e := newEnvLog(t, "", func(c *config.Config) { withCost(c); withAPI(c) }, slog.New(slog.NewTextHandler(&log, nil)))
	if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "password_hashing.iterations") {
		t.Errorf("no start warning:\n%s", log.String())
	}
	for _, name := range []string{"admin", "alice"} {
		if it := iterOf(e.user(name).PasswordHash); it != "1500" {
			t.Errorf("%s's hash: %s iterations", name, it)
		}
	}
	if st, body := e.testAPICall("POST", "/test/users", apiKey, `{"username": "zoe", "password": "zoe-pass-1"}`); st != 201 {
		t.Fatalf("user: %d %s", st, body)
	}
	if it := iterOf(e.user("zoe").PasswordHash); it != "1500" {
		t.Errorf("a test API user's hash: %s iterations", it)
	}
	if st, body := e.testAPICall("POST", "/test/users/import", apiKey, `[{"username": "imp", "password": "imp-pass-1"}]`); st != 201 {
		t.Fatalf("import: %d %s", st, body)
	}
	if it := iterOf(e.user("imp").PasswordHash); it != "1500" {
		t.Errorf("an imported user's hash: %s iterations", it)
	}
	a, _ := e.signIn("admin", "admin-pass")
	if _, body := a.get("/admin"); !strings.Contains(body, "1500 PBKDF2 iterations") || !strings.Contains(body, "Below the default") {
		t.Error("the overview does not show the lowered cost")
	}
	// Without the setting: no warning, and the overview shows no lowered cost.
	var plain bytes.Buffer
	p := newEnvLog(t, "", nil, slog.New(slog.NewTextHandler(&plain, nil)))
	if strings.Contains(plain.String(), "password_hashing") {
		t.Error("a warning without the setting")
	}
	pa, _ := p.signIn("admin", "admin-pass")
	if _, body := pa.get("/admin"); strings.Contains(body, "Below the default") {
		t.Error("the overview warns without the setting")
	}
}

// Spec: operation / Unknown user check follows the cost
func TestDummyCheckCost(t *testing.T) {
	t.Parallel()
	if it := iterOf(newEnvCfg(t, withCost).srv.dummyHash); it != "1500" {
		t.Errorf("the unknown-user check hashes with %s iterations", it)
	}
}

// Every hash the server makes goes through s.hashPassword (the configured
// cost), and every unknown-user check through s.dummyCheck.
func TestHashPasswordThroughServer(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`store\.(HashPassword|DummyCheck)\(`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if re.MatchString(line) {
				t.Errorf("%s:%d: %s (use s.hashPassword or s.dummyCheck)", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// importUsers posts body to /test/users/import with the content type.
func (e *env) importUsers(contentType, body string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+"/test/users/import", strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var b bytes.Buffer
	b.ReadFrom(res.Body)
	return res.StatusCode, b.String()
}

// Spec: operation / Import JSON through the test API
func TestImportJSON(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	st, body := e.importUsers("application/json", `[{"username": "imp1", "password": "imp-pass-1", "email": "imp1@example.test"}, {"username": "imp2", "password": "imp-pass-2", "groups": ["g"]}]`)
	if st != 201 || !strings.Contains(body, `"created":2`) || !strings.Contains(body, `"username":"imp1"`) {
		t.Fatalf("import: %d %s", st, body)
	}
	e.signIn("imp1", "imp-pass-1")
	e.signIn("imp2", "imp-pass-2")
	// An object with users (a configuration or an export) works too.
	if st, body := e.importUsers("application/json", `{"issuer": "ignored", "users": [{"username": "imp3", "password": "imp-pass-3"}]}`); st != 201 || !strings.Contains(body, `"created":1`) {
		t.Errorf("an object with users: %d %s", st, body)
	}
	if e.user("imp1").Email != "imp1@example.test" || e.user("imp2").Groups[0] != "g" {
		t.Error("the imported values")
	}
}

// Spec: operation / Import CSV
func TestImportCSV(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	csv := "username,password,email,groups,claim:department,admin\r\ncarl,carl-pass-1,carl@x.test,staff;eng,R&D,true\r\ndina,dina-pass-1,,staff,Sales,\r\n"
	st, body := e.importUsers("text/csv", csv)
	if st != 201 || !strings.Contains(body, `"created":2`) {
		t.Fatalf("import: %d %s", st, body)
	}
	c, d := e.user("carl"), e.user("dina")
	if c.Email != "carl@x.test" || strings.Join(c.Groups, ",") != "staff,eng" || c.Claims["department"] != "R&D" || !c.Admin {
		t.Errorf("carl: %+v", c)
	}
	if d.Email != "" || d.Claims["department"] != "Sales" || d.Admin {
		t.Errorf("dina: %+v", d)
	}
	e.signIn("dina", "dina-pass-1")
}

// Spec: operation / Unknown CSV column
func TestImportCSVUnknownColumn(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	for _, c := range []struct{ csv, want string }{
		{"username,nickname\nzed,z\n", `unknown column \"nickname\"`},
		{"username,email,email\nzed,a,b\n", `column \"email\" appears twice`},
		{"email\nzed@x.test\n", `no \"username\" column`},
		{"username,password\nzed\n", "line 2"},
		{"username,mfa\nzed,\nyan,sometimes\n", "line 3"},
	} {
		if st, body := e.importUsers("text/csv", c.csv); st != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%q: %d %s", c.csv, st, body)
		}
	}
	if _, err := e.srv.store.UserByUsername("zed"); err == nil {
		t.Error("zed was created")
	}
}

// Spec: operation / Import refused as a whole
func TestImportRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if st, body := e.importUsers("application/json", `[{"username": "zed"}, {"username": "alice"}]`); st != 409 || !strings.Contains(body, `alice`) {
		t.Errorf("an existing username: %d %s", st, body)
	}
	for _, c := range []struct{ body, want string }{
		{`[{"username": "zed", "mfa": "sometimes"}]`, "sometimes"},
		{`[{"username": "zed", "nickname": "z"}]`, "nickname"},
		{`[{"username": "yan"}, {"username": "zed", "totp_secret": "!!"}]`, "users[1]"},
		{`[]`, "no users"},
		{`"x"`, "a list of users"},
	} {
		if st, body := e.importUsers("application/json", c.body); st != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", c.body, st, body)
		}
	}
	var many strings.Builder
	many.WriteString("username\n")
	for i := range 10001 {
		fmt.Fprintf(&many, "u%d\n", i)
	}
	if st, body := e.importUsers("text/csv", many.String()); st != 400 || !strings.Contains(body, "at most 10000") {
		t.Errorf("10001 users: %d %.200s", st, body)
	}
	if _, err := e.srv.store.UserByUsername("zed"); err == nil {
		t.Error("zed was created")
	}
}

// Spec: operation / Imported users are provisioned
func TestImportProvisioned(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, withAPI)
	if st, body := s.importUsers("application/json", `[{"username": "pro1", "password": "pro-pass-1"}, {"username": "pro2", "password": "pro-pass-2"}]`); st != 201 || strings.Contains(body, "provisioning_failed\":[\"") {
		t.Fatalf("import: %d %s", st, body)
	}
	for _, u := range []string{"pro1", "pro2"} {
		if id, _ := f.user(u); id == "" {
			t.Errorf("%s was not provisioned", u)
		}
	}
}

// Spec: operation / Generate through the test API
func TestGenerateUsers(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	st, body := e.testAPICall("POST", "/test/users/generate", apiKey, `{"count": 120, "username": "load{n}", "password": "pw-{n}", "email": "load{n}@example.test", "groups": ["load"], "claims": {"seq": "n{n}", "tier": 2}}`)
	if st != 201 || !strings.Contains(body, `"created":120`) {
		t.Fatalf("generate: %d %.300s", st, body)
	}
	var names []string
	for _, u := range e.srv.store.Users() {
		if strings.HasPrefix(u.Username, "load") {
			names = append(names, u.Username)
		}
	}
	sort.Strings(names)
	if len(names) != 120 || names[0] != "load001" || names[119] != "load120" {
		t.Fatalf("generated %d users: %v...", len(names), names[:min(3, len(names))])
	}
	u := e.user("load007")
	if u.Email != "load007@example.test" || u.Groups[0] != "load" || u.Claims["seq"] != "n007" || fmt.Sprint(u.Claims["tier"]) != "2" {
		t.Errorf("load007: %+v", u)
	}
	e.signIn("load007", "pw-007")
	// start moves the numbers; the width follows the largest.
	if st, body := e.testAPICall("POST", "/test/users/generate", apiKey, `{"count": 3, "start": 98, "username": "s{n}"}`); st != 201 || !strings.Contains(body, `"s098"`) || !strings.Contains(body, `"s100"`) {
		t.Errorf("start 98: %d %s", st, body)
	}
}

// Spec: operation / Generation refused
func TestGenerateRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.testAPICall("POST", "/test/users", apiKey, `{"username": "gen3"}`)
	for _, c := range []struct {
		body, want string
		st         int
	}{
		{`{"count": 5, "username": "gen"}`, "{n}", 400},
		{`{"count": 0, "username": "gen{n}"}`, "count", 400},
		{`{"count": 10001, "username": "gen{n}"}`, "count", 400},
		{`{"count": 5, "start": -1, "username": "gen{n}"}`, "start", 400},
		{`{"count": 5, "username": "gen{n}", "nick": "x"}`, "nick", 400},
		{`{"count": 5, "username": "gen{n}", "mfa": "sometimes"}`, "sometimes", 400},
		{`{"count": 5, "username": "gen{n}"}`, `gen3`, 409},
	} {
		if st, body := e.testAPICall("POST", "/test/users/generate", apiKey, c.body); st != c.st || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %s", c.body, st, body)
		}
	}
	if _, err := e.srv.store.UserByUsername("gen1"); err == nil {
		t.Error("gen1 was created")
	}
}

// Spec: operation / Larger uploads
func TestBulkLargeUpload(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	big := strings.Repeat("a", 3<<20)
	if st, body := e.importUsers("application/json", `[{"username": "big", "name": "`+big+`"}]`); st != 201 {
		t.Errorf("a 3 MiB import: %d %.200s", st, body)
	}
	huge := strings.Repeat("a", 9<<20)
	if st, body := e.importUsers("application/json", `[{"username": "huge", "name": "`+huge+`"}]`); st != 400 || !strings.Contains(body, "at most 8 MiB") {
		t.Errorf("a 9 MiB import: %d %.200s", st, body)
	}
}

// Spec: operation / Import from the admin UI
func TestImportAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	if _, body := a.get("/admin/users"); !strings.Contains(body, `href="/admin/users/import"`) || !strings.Contains(body, `href="/admin/users/generate"`) {
		t.Error("the Users page does not link the bulk pages")
	}
	if res, body := a.get("/admin/users/import"); res.StatusCode != 200 || !strings.Contains(body, `enctype="multipart/form-data"`) {
		t.Fatalf("import page: %d", res.StatusCode)
	}
	res, _ := a.postFile("/admin/users/import", map[string]string{"csrf": csrf}, []byte("username,password\nimpa,impa-pass-1\nimpb,impb-pass-1\n"))
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin/users?msg=users-created&n=2" {
		t.Fatalf("import: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if _, body := a.get(res.Header.Get("Location")); !strings.Contains(body, "2 users created.") {
		t.Error("the Users page does not say how many")
	}
	e.signIn("impb", "impb-pass-1")
	// JSON is recognised by its first character.
	if res, _ := a.postFile("/admin/users/import", map[string]string{"csrf": csrf}, []byte(` [{"username": "impc"}]`)); res.StatusCode != 303 {
		t.Errorf("a JSON file: %d", res.StatusCode)
	}
	for _, c := range []struct{ file, want string }{
		{"username,nickname\nx,y\n", "unknown column"},
		{"username\nalice\n", "alice"},
	} {
		if res, body := a.postFile("/admin/users/import", map[string]string{"csrf": csrf}, []byte(c.file)); res.StatusCode < 400 || !strings.Contains(body, "No user was created") || !strings.Contains(body, c.want) {
			t.Errorf("%q: %d", c.file, res.StatusCode)
		}
	}
	// Files may be larger than other requests.
	if res, _ := a.postFile("/admin/users/import", map[string]string{"csrf": csrf}, []byte(`[{"username": "impbig", "name": "`+strings.Repeat("a", 3<<20)+`"}]`)); res.StatusCode != 303 {
		t.Errorf("a 3 MiB file: %d", res.StatusCode)
	}
	// n is shown only as a count.
	if _, body := a.get("/admin/users?msg=users-created&n=<b>x</b>"); strings.Contains(body, "<b>x") || strings.Contains(body, "users created") {
		t.Error("a non-numeric n reached the page")
	}
}

// Spec: operation / Generate from the admin UI
func TestGenerateAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	if res, _ := a.get("/admin/users/generate"); res.StatusCode != 200 {
		t.Fatalf("generate page: %d", res.StatusCode)
	}
	res, _ := a.post("/admin/users/generate", url.Values{"csrf": {csrf}, "count": {"5"}, "start": {""}, "username": {"adm{n}"}, "password": {"adm-pass-{n}"}, "email": {"adm{n}@x.test"}, "groups": {"red, blue"}})
	if res.StatusCode != 303 || res.Header.Get("Location") != "/admin/users?msg=users-created&n=5" {
		t.Fatalf("generate: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if u := e.user("adm5"); u.Email != "adm5@x.test" || strings.Join(u.Groups, ",") != "red,blue" {
		t.Errorf("adm5: %+v", u)
	}
	e.signIn("adm3", "adm-pass-3")
	if res, body := a.post("/admin/users/generate", url.Values{"csrf": {csrf}, "count": {"x"}, "username": {"b{n}"}}); res.StatusCode != 400 || !strings.Contains(body, "count") {
		t.Errorf("a bad count: %d", res.StatusCode)
	}
	if res, body := a.post("/admin/users/generate", url.Values{"csrf": {csrf}, "count": {"2"}, "username": {"adm{n}"}}); res.StatusCode != 409 || !strings.Contains(body, "adm1") {
		t.Errorf("existing users: %d", res.StatusCode)
	}
}

// Spec: operation / Bulk pages for admins only
func TestBulkAdminOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, csrf := e.signIn("alice", "alice-pass")
	for _, p := range []string{"/admin/users/import", "/admin/users/generate"} {
		if res, _ := b.get(p); res.StatusCode != 403 {
			t.Errorf("GET %s for alice: %d", p, res.StatusCode)
		}
	}
	if res, _ := b.post("/admin/users/generate", url.Values{"csrf": {csrf}, "count": {"2"}, "username": {"x{n}"}}); res.StatusCode != 403 {
		t.Errorf("generate for alice: %d", res.StatusCode)
	}
	if res, _ := b.postFile("/admin/users/import", map[string]string{"csrf": csrf}, []byte("username\nx1\n")); res.StatusCode != 403 {
		t.Errorf("import for alice: %d", res.StatusCode)
	}
	if _, err := e.srv.store.UserByUsername("x1"); err == nil {
		t.Error("alice created users")
	}
}
