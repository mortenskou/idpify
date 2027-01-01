package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/store"

	"github.com/mortenskou/idpify/internal/config"
)

// State snapshots (openspec change state-snapshots).

// Spec: operation / Seeded consent
func TestSeedConsentsSignIn(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients[0].Consent = true
		c.Users[0].Consents = map[string][]string{"web": {"openid", "profile"}}
		c.Users[0].CreatedAt = created
	})
	if u := e.user("alice"); !u.CreatedAt.Equal(created) || len(u.Consents["web"].Scopes) != 2 {
		t.Fatalf("seeded alice: created %s, consents %+v", u.CreatedAt, u.Consents)
	}
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid profile"}}
	b.code(q) // fails the test at a consent page
	// A scope beyond the seeded consent is asked for.
	q.Set("scope", "openid profile email")
	res, body := b.follow(b.get("/authorize?" + q.Encode()))
	if res.StatusCode != 200 || !reConsentReq.MatchString(body) {
		t.Errorf("a scope beyond the seeded consent: %d, no consent page", res.StatusCode)
	}
}

// newSnap is a server with the test API and consent asked by web.
func newSnap(t *testing.T) *env {
	t.Helper()
	return newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		c.Clients[0].Consent = true
	})
}

// snap sends a test API request and returns the status and body.
func (e *env) snap(method, path, body string) (int, string) {
	e.t.Helper()
	return e.testAPICall(method, path, apiKey, body)
}

// consentAlice records alice's consent to web for openid profile.
func (e *env) consentAlice() {
	e.t.Helper()
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error {
		u.Consents = map[string]store.Consent{"web": {Scopes: []string{"openid", "profile"}, GrantedAt: e.srv.now()}}
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

// Spec: operation / Save through the test API
func TestSnapshotSave(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.consentAlice()
	if st, body := e.snap("POST", "/test/outages", `{"endpoints": ["userinfo"], "mode": "status", "status": 503}`); st != 201 {
		t.Fatalf("outage: %d %s", st, body)
	}
	st, body := e.snap("POST", "/test/snapshots", `{"name": "consented"}`)
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	if st != 201 || out["name"] != "consented" || out["sessions"] != false || out["size"] == nil || out["created_at"] == nil {
		t.Fatalf("save: %d %s", st, body)
	}
	st, body = e.snap("GET", "/test/snapshots", "")
	if st != 200 || !strings.Contains(body, `"name":"consented"`) {
		t.Errorf("list: %d %s", st, body)
	}
}

// Spec: operation / Too many snapshots
func TestSnapshotLimit(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	for i := range 20 {
		if st, body := e.snap("POST", "/test/snapshots", fmt.Sprintf(`{"name": "s%d"}`, i)); st != 201 {
			t.Fatalf("snapshot %d: %d %s", i, st, body)
		}
	}
	if st, _ := e.snap("POST", "/test/snapshots", `{"name": "s20"}`); st != 409 {
		t.Errorf("21st snapshot: %d", st)
	}
	if st, _ := e.snap("POST", "/test/snapshots", `{"name": "s3"}`); st != 201 {
		t.Errorf("saving over an existing name at the limit: %d", st)
	}
	if _, body := e.snap("GET", "/test/snapshots", ""); strings.Contains(body, `"s20"`) {
		t.Error("the refused snapshot was kept")
	}
}

// Spec: operation / Snapshot name checked
func TestSnapshotName(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	for _, name := range []string{"../x", "", ".hidden", strings.Repeat("a", 65)} {
		if st, body := e.snap("POST", "/test/snapshots", fmt.Sprintf(`{"name": %q}`, name)); st != 400 || !strings.Contains(body, "snapshot name") {
			t.Errorf("name %q: %d %s", name, st, body)
		}
	}
}

// Spec: operation / State comes back
func TestSnapshotRestoreState(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.consentAlice()
	e.snap("POST", "/test/outages", `{"endpoints": ["userinfo"], "mode": "status", "status": 503}`)
	e.snap("POST", "/test/snapshots", `{"name": "consented"}`)
	if st, _ := e.snap("POST", "/test/reset", ""); st != 204 {
		t.Fatal("reset")
	}
	if len(e.user("alice").Consents) != 0 {
		t.Fatal("reset kept the consent")
	}
	if st, body := e.snap("POST", "/test/snapshots/consented/restore", ""); st != 204 {
		t.Fatalf("restore: %d %s", st, body)
	}
	b, _ := e.signIn("alice", "alice-pass")
	b.code(url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid profile"}})
	if _, body := e.snap("GET", "/test/outages", ""); !strings.Contains(body, `"userinfo"`) {
		t.Errorf("the outage is not back: %s", body)
	}
	if _, body := e.snap("GET", "/test/snapshots", ""); !strings.Contains(body, `"consented"`) {
		t.Error("the snapshot is gone after restoring it")
	}
	if st, _ := e.snap("POST", "/test/reset", ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	if _, body := e.snap("GET", "/test/snapshots", ""); !strings.Contains(body, `"consented"`) {
		t.Error("reset removed the snapshot")
	}
}

// Spec: operation / Sessions come back
func TestSnapshotRestoreSessions(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b, tok := e.webTokens(url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid offline_access"}})
	rt, _ := tok["refresh_token"].(string)
	if rt == "" {
		t.Fatalf("no refresh token: %v", tok)
	}
	if st, body := e.snap("POST", "/test/snapshots", `{"name": "signed-in", "sessions": true}`); st != 201 || !strings.Contains(body, `"sessions":true`) {
		t.Fatalf("save: %d %s", st, body)
	}
	e.snap("POST", "/test/reset", "")
	if b.signedIn() {
		t.Fatal("still signed in after reset")
	}
	if st, body := e.snap("POST", "/test/snapshots/signed-in/restore", ""); st != 204 {
		t.Fatalf("restore: %d %s", st, body)
	}
	if !b.signedIn() {
		t.Error("the session did not come back")
	}
	if st, out := e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 {
		t.Errorf("refresh token after the restore: %d %v", st, out)
	}
}

// Spec: operation / Changes after the snapshot are gone
func TestSnapshotRestoreDiscards(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.snap("POST", "/test/snapshots", `{"name": "base"}`)
	if st, body := e.snap("POST", "/test/users", `{"username": "gina", "password": "gina-pass-1"}`); st >= 300 {
		t.Fatalf("user: %d %s", st, body)
	}
	if st, body := e.snap("PATCH", "/test/clients/web", `{"fault": "expired"}`); st != 204 {
		t.Fatalf("client: %d %s", st, body)
	}
	if st, body := e.snap("POST", "/test/snapshots/base/restore", ""); st != 204 {
		t.Fatalf("restore: %d %s", st, body)
	}
	if _, err := e.srv.store.UserByUsername("gina"); err == nil {
		t.Error("gina is still there")
	}
	if c, _ := e.srv.store.Client("web"); c.Fault != "" {
		t.Errorf("web's fault is %q", c.Fault)
	}
}

// Spec: operation / Unknown snapshot
func TestSnapshotUnknown(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	for _, c := range []struct{ method, path string }{{"POST", "/test/snapshots/missing/restore"}, {"GET", "/test/snapshots/missing"}, {"DELETE", "/test/snapshots/missing"}} {
		if st, _ := e.snap(c.method, c.path, ""); st != 404 {
			t.Errorf("%s %s: %d", c.method, c.path, st)
		}
	}
}

// download fetches a snapshot's document and checks it is a download.
func (e *env) download(name string) []byte {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/test/snapshots/"+name, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Content-Disposition") != `attachment; filename="`+name+`.json"` {
		e.t.Fatalf("download of %s: %d %v", name, res.StatusCode, res.Header)
	}
	return b
}

// Spec: operation / Download and upload
func TestSnapshotDownloadUpload(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.consentAlice()
	e.snap("POST", "/test/snapshots", `{"name": "base"}`)
	doc := e.download("base")
	if st, body := e.snap("PUT", "/test/snapshots/copy", string(doc)); st != 201 || !strings.Contains(body, `"name":"copy"`) {
		t.Fatalf("upload: %d %s", st, body)
	}
	e.snap("POST", "/test/reset", "")
	if st, body := e.snap("POST", "/test/snapshots/copy/restore", ""); st != 204 {
		t.Fatalf("restore: %d %s", st, body)
	}
	if c := e.user("alice").Consents["web"]; len(c.Scopes) != 2 {
		t.Errorf("alice's consent after restoring the upload: %+v", c)
	}
	// Uploads are allowed more than other requests' 1 MiB.
	var tree map[string]any
	json.Unmarshal(doc, &tree)
	tree["users"] = append(tree["users"].([]any), map[string]any{"username": "big", "password": "big-pass", "name": strings.Repeat("a", 3<<20)})
	big, _ := json.Marshal(tree)
	if st, body := e.snap("PUT", "/test/snapshots/big", string(big)); st != 201 {
		t.Errorf("a 3 MiB upload: %d %.200s", st, body)
	}
}

// Spec: operation / Upload refused
func TestSnapshotUploadRefused(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.snap("POST", "/test/snapshots", `{"name": "base"}`)
	good := string(e.download("base"))
	_, plain := e.snap("GET", "/test/config?credentials=true", "")
	for _, c := range []struct{ name, doc, want string }{
		{"broken", "{", "unexpected EOF"},
		{"version", strings.Replace(good, `"version": 1`, `"version": 2`, 1), "snapshot.version 2 is not supported"},
		{"plain", plain, "no snapshot block"},
		{"env", strings.Replace(good, `"username": "alice"`, `"username": "${HOME}"`, 1), "HOME is not set"},
		{"large", good[:len(good)-1] + `, "x": "` + strings.Repeat("a", maxSnapshotSize) + `"}`, "at most 8 MiB"},
	} {
		if st, body := e.snap("PUT", "/test/snapshots/"+c.name, c.doc); st != 400 || !strings.Contains(body, c.want) {
			t.Errorf("%s: %d %.300s", c.name, st, body)
		}
	}
	if _, body := e.snap("GET", "/test/snapshots", ""); strings.Count(body, `"name"`) != 1 {
		t.Errorf("a refused upload was kept: %s", body)
	}
}

// A snapshot's sessions of a user it holds as disabled are not loaded, as
// at a start.
func TestSnapshotSessionsOfDisabledUser(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b, _ := e.signIn("alice", "alice-pass")
	e.snap("POST", "/test/snapshots", `{"name": "base", "sessions": true}`)
	d := json.NewDecoder(bytes.NewReader(e.download("base")))
	d.UseNumber()
	var tree map[string]any
	if err := d.Decode(&tree); err != nil {
		t.Fatal(err)
	}
	for _, u := range tree["users"].([]any) {
		if u := u.(map[string]any); u["username"] == "alice" {
			u["disabled"] = true
		}
	}
	edited, _ := json.Marshal(tree)
	if st, body := e.snap("PUT", "/test/snapshots/edited", string(edited)); st != 201 {
		t.Fatalf("upload: %d %s", st, body)
	}
	if st, _ := e.snap("POST", "/test/snapshots/edited/restore", ""); st != 204 {
		t.Fatal("restore")
	}
	if !e.user("alice").Disabled || b.holdsSession() {
		t.Error("a disabled user's session was restored")
	}
}

// Spec: operation / Start from a snapshot file
func TestSnapshotStart(t *testing.T) {
	t.Parallel()
	e := newSnap(t)
	e.consentAlice()
	e.signIn("alice", "alice-pass")
	e.snap("POST", "/test/snapshots", `{"name": "base", "sessions": true}`)
	srv := exportStart(t, e.download("base"))
	u, err := srv.store.UserByUsername("alice")
	if err != nil || len(u.Consents["web"].Scopes) != 2 {
		t.Fatalf("alice on the new server: %v %+v", err, u)
	}
	n := 0
	srv.sessions.each(func(_ string, s *Session) {
		if s.UserID == u.ID {
			n++
		}
	})
	if n != 1 {
		t.Errorf("alice's sessions on the new server: %d", n)
	}
}

// postFile posts a multipart form with the file doc as "file".
func (b *browser) postFile(u string, fields map[string]string, doc []byte) (*http.Response, string) {
	b.e.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", "snapshot.json")
	fw.Write(doc)
	mw.Close()
	res, err := b.c.Post(b.abs(u), mw.FormDataContentType(), &body)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res, string(out)
}

// Spec: operation / Save and restore from the admin UI
func TestSnapshotAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	if res, body := a.get("/admin/snapshots"); res.StatusCode != 200 || !strings.Contains(body, "No snapshots") {
		t.Fatalf("empty list: %d", res.StatusCode)
	}
	if res, body := a.post("/admin/snapshots/new", url.Values{"csrf": {csrf}, "name": {"../x"}}); res.StatusCode != 400 || !strings.Contains(body, "snapshot name") {
		t.Errorf("a bad name: %d", res.StatusCode)
	}
	if res, _ := a.post("/admin/snapshots/new", url.Values{"csrf": {csrf}, "name": {"before"}}); res.StatusCode != 303 || res.Header.Get("Location") != "/admin/snapshots?msg=snapshot-saved" {
		t.Fatalf("save: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	res, body := a.get("/admin/snapshots")
	if !strings.Contains(body, ">before<") || !strings.Contains(body, `action="/admin/snapshots/before/restore"`) || !strings.Contains(body, "data-confirm") {
		t.Errorf("the list: %d\n%s", res.StatusCode, body)
	}
	st, disp, cache, doc := exportGet(t, a, "/admin/snapshots/before/download")
	if st != 200 || disp != `attachment; filename="before.json"` || cache != "no-store" || !strings.Contains(doc, `"snapshot"`) {
		t.Fatalf("download: %d %q %q", st, disp, cache)
	}
	// Upload: a broken file, one too large, then the download as "copy".
	if res, body := a.postFile("/admin/snapshots/upload", map[string]string{"csrf": csrf, "name": "bad"}, []byte("{")); res.StatusCode != 400 || !strings.Contains(body, "unexpected EOF") {
		t.Errorf("a broken upload: %d", res.StatusCode)
	}
	if res, body := a.postFile("/admin/snapshots/upload", map[string]string{"csrf": csrf, "name": "big"}, bytes.Repeat([]byte(" "), maxSnapshotSize+1)); res.StatusCode != 400 || !strings.Contains(body, "not uploaded: a snapshot is at most 8 MiB") {
		t.Errorf("a large upload: %d", res.StatusCode)
	}
	if res, _ := a.postFile("/admin/snapshots/upload", map[string]string{"csrf": csrf, "name": "copy"}, []byte(doc)); res.StatusCode != 303 {
		t.Fatalf("upload: %d", res.StatusCode)
	}
	if res, _ := a.post("/admin/snapshots/copy/delete", url.Values{"csrf": {csrf}}); res.StatusCode != 303 {
		t.Errorf("delete: %d", res.StatusCode)
	}
	if _, ok := e.srv.snapshots.get("copy"); ok {
		t.Error("the deleted snapshot is kept")
	}
	// A user added after the snapshot goes with the restore, and so does
	// the admin's session: the browser signs in again.
	a.post("/admin/users/new", url.Values{"csrf": {csrf}, "username": {"erin"}, "email": {"erin@x.test"}, "password": {"erin-pass-1"}})
	if _, err := e.srv.store.UserByUsername("erin"); err != nil {
		t.Fatal("erin not created")
	}
	if res, _ := a.post("/admin/snapshots/before/restore", url.Values{"csrf": {csrf}}); res.StatusCode != 303 || res.Header.Get("Location") != "/admin/snapshots?msg=snapshot-restored" {
		t.Fatalf("restore: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := e.srv.store.UserByUsername("erin"); err == nil {
		t.Error("erin is still there")
	}
	if res, _ := a.get("/admin/snapshots?msg=snapshot-restored"); res.StatusCode != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Errorf("after the restore: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
}

// Spec: operation / Snapshots page for admins only
func TestSnapshotAdminOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.srv.saveSnapshot("base", false)
	b, csrf := e.signIn("alice", "alice-pass")
	for _, p := range []string{"/admin/snapshots", "/admin/snapshots/new", "/admin/snapshots/upload", "/admin/snapshots/base/download"} {
		if res, body := b.get(p); res.StatusCode != 403 || strings.Contains(body, "password_hash") {
			t.Errorf("GET %s for alice: %d", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/admin/snapshots/new", "/admin/snapshots/base/restore", "/admin/snapshots/base/delete"} {
		if res, _ := b.post(p, url.Values{"csrf": {csrf}, "name": {"x"}}); res.StatusCode != 403 {
			t.Errorf("POST %s for alice: %d", p, res.StatusCode)
		}
	}
	if res, _ := b.postFile("/admin/snapshots/upload", map[string]string{"csrf": csrf, "name": "x"}, []byte("{}")); res.StatusCode != 403 {
		t.Errorf("upload for alice: %d", res.StatusCode)
	}
	if len(e.srv.snapshots.list()) != 1 {
		t.Error("alice changed the snapshots")
	}
}
