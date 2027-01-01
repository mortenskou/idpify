package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/totp"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Configuration export and seeds with stored credentials (openspec change
// config-export).

// Spec: operation / Seeded password hash
func TestSeedPasswordHash(t *testing.T) {
	t.Parallel()
	hash, _ := store.HashPassword("carol-pass")
	adminHash, _ := store.HashPassword("admin-hash-pass")
	codeHash, _ := store.HashPassword("4321")
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	credID := []byte("carol-key")
	id := base64.RawURLEncoding.EncodeToString(credID)
	e := newEnvCfg(t, func(c *config.Config) {
		c.Admin.Password, c.Admin.PasswordHash = "", adminHash
		c.Users = append(c.Users, config.UserSeed{Username: "carol", Email: "carol@x.test", PasswordHash: hash, CIBAUserCodeHash: codeHash,
			Passkeys: []config.PasskeySeed{{ID: id, Name: "Laptop", PublicKey: der, Alg: -7, UserVerified: true}}})
	})
	k := &softKey{key: pk, id: credID, rpID: e.srv.rp.ID, origin: e.srv.rp.Origins[0]}
	e.signIn("admin", "admin-hash-pass") // fails the test unless signed in
	u, err := e.srv.store.UserByUsername("carol")
	if err != nil || len(u.Passkeys) != 1 || u.Passkeys[0].ID != id || u.Passkeys[0].Name != "Laptop" || u.CIBAUserCodeHash != codeHash {
		t.Fatalf("seeded passkey: %v %+v", err, u)
	}
	// The seeded passkey is a working second factor.
	b, flow := e.startLogin("/authorize?" + spaQuery().Encode())
	// The seeded hash takes carol's password: the flow goes on to the
	// second factor.
	if _, body := b.follow(b.password(`name="flow" value="`+flow+`"`, "carol", "carol-pass")); !strings.Contains(body, "data-passkey-login") || strings.Contains(body, `name="password"`) {
		t.Fatalf("carol's password with a seeded hash:\n%s", body)
	}
	st, opts := b.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	if st != 200 {
		t.Fatalf("passkey begin: %d %v", st, opts)
	}
	if st, out := b.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, ""); st != 200 {
		t.Fatalf("seeded passkey refused: %d %v", st, out)
	}
}

// exportRich is a server with more than the default seeds: a client with
// many settings, an API, a provisioning target, a user with a CIBA code,
// and a user changed after the start.
func exportRich(t *testing.T) *env {
	t.Helper()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "shop", ClientSecret: "shop-secret-value", Name: "Shop",
			RedirectURIs: []string{"https://shop.test/cb"}, Consent: true, RequiredScopes: []string{"profile"}, Fault: "expired",
			BackchannelLogoutURI: "https://shop.test/bcl", AllowedOrigins: []string{"https://shop.test"}, ClaimsParameter: "scopes"},
			config.ClientSeed{ClientID: "api", ClientSecret: "api-secret-value", RedirectURIs: []string{"https://api.test/cb"},
				APIScopes: []string{"read"}, TokenExchange: true})
		c.ServiceProviders = append(c.ServiceProviders, config.SPSeed{EntityID: "https://sp2.test", Name: "SP two",
			ACSURLs: []string{"https://sp2.test/acs"}, SignResponse: true, SLOURL: "https://sp2.test/slo"})
		off := false
		c.Provisioning = append(c.Provisioning, config.ProvisioningSeed{ID: "hr", Name: "HR", Enabled: &off,
			BaseURL: "https://hr.test/scim/v2", Token: "scim-token-value", ProvisionGroups: true, CycleInterval: "40m", Deprovision: "disable", PatchStyle: "standard"})
		c.Users = append(c.Users, config.UserSeed{ID: "carol-1", Username: "carol", Password: "carol-pass", CIBAUserCode: "4321",
			Email: "carol@x.test", Name: "Price ${AMOUNT}", Groups: []string{"sales"}, Claims: map[string]any{"level": float64(3)}})
	})
	// A change through the store after the start, as the admin UI makes.
	if _, err := e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error {
		u.Name, u.Groups = "Alice Changed", []string{"eng", "ops"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// exportStart starts a new server from an exported document (an env
// variable's value is in vars) and returns its store's view.
func exportStart(t *testing.T, doc []byte) *Server {
	t.Helper()
	cfg, err := config.Parse("export", doc)
	if err != nil {
		t.Fatalf("the export does not load: %v\n%s", err, doc)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("no server from the export: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

// comparable is a store record as JSON without the fields an export does
// not carry: times, consents and first authorizations (state), the last
// TOTP step, a registered client's registration, a passkey's last use.
func comparable(t *testing.T, v any) string {
	t.Helper()
	b, _ := json.Marshal(v)
	var m map[string]any
	json.Unmarshal(b, &m)
	for _, k := range []string{"created_at", "last_login", "totp_enrolled_at", "totp_last_step", "consents", "apple_apps", "registration"} {
		delete(m, k)
	}
	if ps, ok := m["passkeys"].([]any); ok {
		for _, p := range ps {
			delete(p.(map[string]any), "last_used")
		}
	}
	out, _ := json.Marshal(m)
	return string(out)
}

// Spec: operation / Round trip
func TestExportRoundTrip(t *testing.T) {
	t.Parallel()
	e := exportRich(t)
	b, csrf := e.signIn("alice", "alice-pass")
	b.addPasskey(csrf, "alice-key")
	doc, _, err := e.srv.exportConfig(exportOptions{credentials: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := exportStart(t, doc)
	for _, u := range e.srv.store.Users() {
		got, err := srv.store.UserByUsername(u.Username)
		if err != nil {
			t.Errorf("user %s missing after the round trip", u.Username)
			continue
		}
		if a, b := comparable(t, u), comparable(t, got); a != b {
			t.Errorf("user %s changed:\n%s\n%s", u.Username, a, b)
		}
	}
	for _, c := range e.srv.store.Clients() {
		got, err := srv.store.Client(c.ID)
		if err != nil || comparable(t, c) != comparable(t, got) {
			t.Errorf("client %s changed: %v\n%s\n%s", c.ID, err, comparable(t, c), comparable(t, got))
		}
	}
	for _, sp := range e.srv.store.SPs() {
		got, err := srv.store.SP(sp.EntityID)
		if err != nil || comparable(t, sp) != comparable(t, got) {
			t.Errorf("SP %s changed: %v", sp.EntityID, err)
		}
	}
	for _, tg := range e.srv.store.Targets() {
		got, err := srv.store.Target(tg.ID)
		if err != nil || comparable(t, tg) != comparable(t, got) {
			t.Errorf("target %s changed: %v\n%s\n%s", tg.ID, err, comparable(t, tg), comparable(t, got))
		}
	}
	if n, m := len(e.srv.store.Users()), len(srv.store.Users()); n != m {
		t.Errorf("%d users before, %d after", n, m)
	}
}

// Spec: operation / Credentials work after the round trip
func TestExportCredentialsWork(t *testing.T) {
	t.Parallel()
	e := exportRich(t)
	b, csrf := e.signIn("alice", "alice-pass")
	k := b.registerKey(csrf, "alice-key")
	doc, _, _ := e.srv.exportConfig(exportOptions{credentials: true})
	// The new server answers at the same address, so the passkey's origin
	// and the issuer stay.
	srv := exportStart(t, doc)
	e2 := &env{t: t, srv: srv, ts: e.ts}
	e2.cur.Store(srv)
	e.cur.Store(srv)
	// bob: password and TOTP.
	bb, flow := e2.startLogin("/authorize?" + spaQuery().Encode())
	bb.follow(bb.password(`name="flow" value="`+flow+`"`, "bob", "bob-pass"))
	code, _ := totp.Code(bobSeed, time.Now())
	res, _ := bb.follow(bb.post("/login/totp", url.Values{"flow": {flow}, "code": {code}}))
	if cb := callbackParams(t, res); cb.Get("code") == "" {
		t.Errorf("bob with password and TOTP after the round trip: %v", cb)
	}
	// alice: password and the passkey.
	ba, flow := e2.startLogin("/authorize?" + spaQuery().Encode())
	ba.follow(ba.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	st, opts := ba.postJSON("/login/passkey/begin", map[string]string{"flow": flow}, "")
	if st != 200 {
		t.Fatalf("passkey begin: %d %v", st, opts)
	}
	if st, out := ba.postJSON("/login/passkey/finish", map[string]any{"flow": flow, "credential": k.get(opts)}, ""); st != 200 {
		t.Errorf("alice's passkey after the round trip: %d %v", st, out)
	}
}

// exportCanaries are planted in every secret.
var exportCanaries = []string{"canary-admin-pw", "canary-api-key", "canary-initial-token", "canary-firebase-key",
	"canary-user-pw", "canary-ciba", "canary-client-secret", "canary-scim-token", "CANARYTOTPSEEDAB"}

// Spec: operation / No secret in a plain export
func TestExportNoSecrets(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Admin.Password = "canary-admin-pw"
		c.TestMode.APIKey = "canary-api-key"
		c.Registration.Enabled, c.Registration.InitialAccessToken = true, "canary-initial-token"
		c.Users = append(c.Users, config.UserSeed{Username: "dave", Password: "canary-user-pw", CIBAUserCode: "canary-ciba", TOTPSecret: "CANARYTOTPSEEDAB"})
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "c1", ClientSecret: "canary-client-secret", RedirectURIs: []string{"https://c1.test/cb"}})
		c.Provisioning = append(c.Provisioning, config.ProvisioningSeed{ID: "t1", BaseURL: "https://t1.test/scim", Token: "canary-scim-token"})
	})
	e.srv.cfg.Emulate.Firebase.APIKey = "canary-firebase-key" // read only by the export here
	b, csrf := e.signIn("alice", "alice-pass")
	b.addPasskey(csrf, "alice-key")
	doc, vars, err := e.srv.exportConfig(exportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range append(exportCanaries, "pbkdf2-sha256", bobSeed, "passkeys") {
		if strings.Contains(string(doc), c) {
			t.Errorf("the plain export contains %q:\n%s", c, doc)
		}
	}
	names := map[string]bool{}
	for _, v := range vars {
		if names[v.Name] {
			t.Errorf("variable %s twice", v.Name)
		}
		names[v.Name] = true
		if !strings.Contains(string(doc), "${"+v.Name+"}") {
			t.Errorf("variable %s not used in the file", v.Name)
		}
	}
	for _, want := range []string{"IDP_ADMIN_PASSWORD", "IDP_TEST_API_KEY", "IDP_REGISTRATION_TOKEN", "IDP_FIREBASE_API_KEY",
		"IDP_USER_DAVE_PASSWORD", "IDP_USER_DAVE_CIBA_CODE", "IDP_CLIENT_C1_SECRET", "IDP_SCIM_T1_TOKEN"} {
		if !names[want] {
			t.Errorf("no variable %s: %v", want, vars)
		}
	}
	// With every variable set, the file loads.
	t.Run("loads", func(t *testing.T) {
		expanded := string(doc)
		for n := range names {
			expanded = strings.ReplaceAll(expanded, "${"+n+"}", "value-of-"+strings.ToLower(n)+"-0123456789abcdef0123456789")
		}
		if _, err := config.Parse("export", []byte(expanded)); err != nil {
			t.Errorf("the plain export with its variables set does not load: %v", err)
		}
	})
}

// TestExportSecretFieldsKnown makes a new secret-looking setting fail
// until the export knows whether it is a secret.
func TestExportSecretFieldsKnown(t *testing.T) {
	t.Parallel()
	looksSecret := regexp.MustCompile(`(secret|password|api_key|token)$`)
	var walk func(rt reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || rt.PkgPath() != reflect.TypeFor[config.Config]().PkgPath() {
			return
		}
		for i := range rt.NumField() {
			f := rt.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			p := strings.TrimPrefix(path+"."+name, ".")
			if f.Type.Kind() == reflect.String && looksSecret.MatchString(name) && !exportSecretPaths[p] {
				t.Errorf("%s looks like a secret: add it to exportSecretPaths and the export's variables", p)
			}
			walk(f.Type, p)
		}
	}
	walk(reflect.TypeFor[config.Config](), "")
}

// Spec: operation / Literal text that looks like a variable
func TestExportLiteralDollar(t *testing.T) {
	t.Parallel()
	doc, _, err := exportRich(t).srv.exportConfig(exportOptions{credentials: true})
	if err != nil {
		t.Fatal(err)
	}
	srv := exportStart(t, doc)
	if u, err := srv.store.UserByUsername("carol"); err != nil || u.Name != "Price ${AMOUNT}" {
		t.Errorf("carol after the round trip: %v %+v", err, u)
	}
}

// exampleEnv reads an example's example.env into a map.
func exampleEnv(path string) map[string]string {
	env := map[string]string{}
	b, _ := os.ReadFile(path)
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = v
		}
	}
	return env
}

var reExampleVar = regexp.MustCompile(`\$\{([A-Z0-9_]+)(:-([^}]*))?\}`)

// TestExportExamples exports every example's configuration with
// credentials and loads the result again.
func TestExportExamples(t *testing.T) {
	t.Parallel()
	files, _ := filepath.Glob("../../examples/*/config.json")
	more, _ := filepath.Glob("../../examples/*/configs/*.json")
	files = append(files, more...)
	if len(files) < 10 {
		t.Fatalf("only %d example configurations found", len(files))
	}
	for _, f := range files {
		t.Run(filepath.Base(filepath.Dir(f))+"/"+filepath.Base(f), func(t *testing.T) {
			raw, _ := os.ReadFile(f)
			dir := filepath.Dir(f)
			if filepath.Base(dir) == "configs" {
				dir = filepath.Dir(dir)
			}
			env := exampleEnv(filepath.Join(dir, "example.env"))
			text := reExampleVar.ReplaceAllStringFunc(string(raw), func(m string) string {
				sub := reExampleVar.FindStringSubmatch(m)
				if v, ok := env[sub[1]]; ok {
					return v
				}
				if sub[2] != "" {
					return sub[3]
				}
				return "example-value-0123456789abcdef0123456789"
			})
			cfg, err := config.Parse(f, []byte(text))
			if err != nil {
				t.Skipf("does not load here: %v", err)
			}
			if !cfg.InMemory {
				cfg.DataDir = t.TempDir()
			}
			srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Skipf("no server here: %v", err)
			}
			t.Cleanup(srv.Close)
			doc, _, err := srv.exportConfig(exportOptions{credentials: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := config.Parse("export of "+f, doc); err != nil {
				t.Errorf("the export does not load: %v\n%s", err, doc)
			}
		})
	}
}

// exportGet fetches path with the browser and returns the answer.
func exportGet(t *testing.T, b *browser, path string) (int, string, string, string) {
	t.Helper()
	res, body := b.get(path)
	return res.StatusCode, res.Header.Get("Content-Disposition"), res.Header.Get("Cache-Control"), body
}

// Spec: operation / Export from the admin UI
func TestExportAdmin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	res, _ := a.post("/admin/users/new", url.Values{"csrf": {csrf}, "username": {"erin"}, "email": {"erin@x.test"}, "password": {"erin-pass-1"}})
	if res.StatusCode != 303 {
		t.Fatalf("admin user form: %d", res.StatusCode)
	}
	if _, err := e.srv.store.UserByUsername("erin"); err != nil {
		t.Fatalf("erin not created: %v", err)
	}
	if _, err := e.srv.store.UpdateClient("web", func(c *store.Client) error { c.Name = "Web changed"; return nil }); err != nil {
		t.Fatal(err)
	}
	st, disp, cache, body := exportGet(t, a, "/admin/export/config.json")
	if st != 200 || disp != `attachment; filename="config.json"` || cache != "no-store" {
		t.Fatalf("download: %d %q %q", st, disp, cache)
	}
	c, err := config.Parse("download", []byte(strings.NewReplacer("${", "x").Replace(body)))
	if err != nil {
		t.Fatalf("the download does not load: %v\n%s", err, body)
	}
	found := false
	for _, u := range c.Users {
		found = found || u.Username == "erin"
	}
	if !found || !strings.Contains(body, `"name": "Web changed"`) || strings.Contains(body, "pbkdf2") {
		t.Errorf("download lacks erin or the changed client, or has a hash:\n%s", body)
	}
	if _, _, _, body := exportGet(t, a, "/admin/export/config.json?credentials=1"); !strings.Contains(body, `"password_hash": "pbkdf2-sha256$`) {
		t.Errorf("download with credentials has no hashes:\n%s", body)
	}
}

// Spec: operation / Variables listed
func TestExportVariables(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		c.Clients = append(c.Clients, config.ClientSeed{ClientID: "shop", ClientSecret: "shop-secret", RedirectURIs: []string{"https://shop.test/cb"}})
	})
	a, _ := e.signIn("admin", "admin-pass")
	st, _, _, body := exportGet(t, a, "/admin/export")
	for _, want := range []string{"IDP_USER_BOB_PASSWORD", "IDP_CLIENT_SHOP_SECRET", "IDP_ADMIN_PASSWORD", `action="/admin/export/config.json"`} {
		if st != 200 || !strings.Contains(body, want) {
			t.Errorf("export page (%d) lacks %s", st, want)
		}
	}
	if strings.Contains(body, "shop-secret") {
		t.Error("the export page shows a secret")
	}
}

// Spec: operation / Export page for admins only
func TestExportAdminOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	for _, p := range []string{"/admin/export", "/admin/export/config.json", "/admin/export/config.json?credentials=1"} {
		if st, _, _, body := exportGet(t, b, p); st != 403 || strings.Contains(body, "client_secret") {
			t.Errorf("%s for alice: %d", p, st)
		}
	}
	if res, _ := e.browser().get("/admin/export/config.json"); res.StatusCode == 200 {
		t.Error("the download without a session")
	}
}

// Spec: operation / Export through the test API
func TestExportTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if st, body := e.testAPICall("POST", "/test/users", apiKey, `{"username": "frank", "password": "frank-pass-1"}`); st != 201 && st != 200 {
		t.Fatalf("test API user: %d %s", st, body)
	}
	st, body := e.testAPIGet("/test/config", apiKey)
	if st != 200 || !strings.Contains(body, `"username": "frank"`) || !strings.Contains(body, "${IDP_USER_FRANK_PASSWORD}") {
		t.Errorf("/test/config: %d\n%s", st, body)
	}
	if st, body := e.testAPIGet("/test/config?credentials=true", apiKey); st != 200 || !strings.Contains(body, `"password_hash": "pbkdf2-sha256$`) {
		t.Errorf("/test/config with credentials: %d\n%s", st, body)
	}
	if st, _ := e.testAPIGet("/test/config", ""); st != 401 {
		t.Errorf("/test/config without the key: %d", st)
	}
}
