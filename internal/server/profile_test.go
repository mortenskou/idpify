package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Emulation profiles (openspec change emulation-profiles).

// entraBlock is the new form of the Entra profile, with the tenant ID in
// upper case to show it is stored in lower case.
const entraBlock = `"emulate": {"profile": "entra", "entra": {"tenant_id": "6F1C2E4A-0B9D-4C3E-8A7F-123456789ABC"}},`

func TestProfileChosen(t *testing.T) {
	// Not parallel: t.Setenv panics in a parallel test.
	// Spec: emulation-profiles / Entra profile chosen
	e := newEnvJSON(t, entraBlock, nil)
	want := e.ts.URL + "/" + tenant + "/v2.0"
	_, tok := e.codeFlow("/authorize", "/token", "openid profile")
	id := e.idClaims(tok["id_token"].(string))
	if id["iss"] != want || id["tid"] != tenant {
		t.Fatalf("ID token under the Entra profile: iss %v, tid %v", id["iss"], id["tid"])
	}

	// Spec: emulation-profiles / Profile from an environment variable
	t.Setenv("IDPIFY_PROFILE", "entra")
	e = newEnvJSON(t, `"emulate": {"profile": "${IDPIFY_PROFILE:-none}", "entra": {"tenant_id": "`+tenant+`"}},`, nil)
	if d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration"); d["issuer"] != e.ts.URL+"/"+tenant+"/v2.0" {
		t.Fatalf("tenant discovery from the environment: issuer %v", d["issuer"])
	}
}

// Characterisation tests: these held before the server read the profile
// (an explicit none and an empty profile already meant no Entra mode), and
// must keep holding after.
func TestProfileNone(t *testing.T) {
	// Not parallel: t.Setenv panics in a parallel test.
	// Spec: emulation-profiles / Explicit none
	e := newEnvJSON(t, `"emulate": {"profile": "none", "entra": {"tenant_id": "`+tenant+`"}},`, nil)
	_, tok := e.codeFlow("/authorize", "/token", "openid profile")
	id := e.idClaims(tok["id_token"].(string))
	if id["iss"] != e.ts.URL || id["oid"] != nil || id["tid"] != nil || id["ver"] != nil {
		t.Fatalf("ID token without a profile: %v", id)
	}
	for _, p := range []string{"/" + tenant + "/v2.0/.well-known/openid-configuration", "/common/userrealm/alice"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without a profile: %d", p, res.StatusCode)
		}
	}

	// Spec: emulation-profiles / Empty profile from an unset variable
	t.Setenv("IDPIFY_PROFILE", "")
	e = newEnvJSON(t, `"emulate": {"profile": "${IDPIFY_PROFILE:-}"},`, nil)
	if d := e.discovery("/.well-known/openid-configuration"); d["issuer"] != e.ts.URL {
		t.Fatalf("root discovery with an empty profile: issuer %v", d["issuer"])
	}
}

// The legacy half is a characterisation test (the old form worked before
// this change); the new half fails until the server reads the profile.
func TestLegacyEntraSameTokens(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Old and new form give the same tokens
	old := newEnvJSON(t, `"entra": {"tenant_id": "`+tenant+`"},`, nil)
	neu := newEnvJSON(t, entraBlock, nil)
	var oids []any
	for name, e := range map[string]*env{"old": old, "new": neu} {
		path := "/" + tenant + "/oauth2/v2.0/"
		_, tok := e.codeFlow(path+"authorize", path+"token", "openid profile")
		id := e.idClaims(tok["id_token"].(string))
		if id["iss"] != e.ts.URL+"/"+tenant+"/v2.0" || id["tid"] != tenant || id["ver"] != "2.0" {
			t.Fatalf("%s form: %v", name, id)
		}
		oids = append(oids, id["oid"])
	}
	// Both servers seed the same users from the same file, and the user
	// IDs are random, so the oid is compared through the user ID: each is
	// objectID(tenant, alice's ID) on its own server.
	if oids[0] == nil || oids[1] == nil {
		t.Fatalf("oid missing: %v", oids)
	}
	for _, e := range []*env{old, neu} {
		_, tok := e.codeFlow("/authorize", "/token", "openid")
		if got := e.idClaims(tok["id_token"].(string))["oid"]; got != objectID(tenant, e.user("alice").ID) {
			t.Fatalf("oid %v, want the object ID of alice's user ID", got)
		}
	}
}

func TestProfileIssuerEverywhere(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, entraBlock, withAPI)
	want := e.ts.URL + "/" + tenant + "/v2.0"

	// Spec: emulation-profiles / Test API token under a profile
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "openid"}`)
	if st != 200 {
		t.Fatalf("test token: %d %s", st, raw)
	}
	tok := map[string]any{}
	json.Unmarshal([]byte(raw), &tok)
	for _, k := range []string{"id_token", "access_token"} {
		c := e.idClaims(tok[k].(string))
		if c["iss"] != want || c["tid"] != tenant {
			t.Fatalf("%s from the test API: iss %v, tid %v", k, c["iss"], c["tid"])
		}
	}
	if st, _ := e.userinfo(tok["access_token"].(string)); st != 200 {
		t.Fatalf("userinfo with the test API token: %d", st)
	}

	// Spec: emulation-profiles / Token with the configured issuer refused under a profile
	now := time.Now()
	plain, err := e.srv.keys().set.SignAlg(jose.RS256, map[string]any{"iss": e.ts.URL, "sub": e.user("alice").ID, "aud": "web", "client_id": "web",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(), "scope": "openid"}, "at+jwt")
	if err != nil {
		t.Fatal(err)
	}
	st, out := e.tokenAt("/introspect", url.Values{"token": {plain}}, "web", "web-secret")
	if st != 200 || out["active"] != false {
		t.Fatalf("introspection of a token with the configured issuer: %d %v", st, out)
	}
	// The same check passes the profile's own access token.
	if st, out := e.tokenAt("/introspect", url.Values{"token": {tok["access_token"].(string)}}, "web", "web-secret"); st != 200 || out["active"] != true || out["iss"] != want {
		t.Fatalf("introspection of the profile's token: %d %v", st, out)
	}
}

// profileSamples are the settings each registered profile is built with in
// the route-table test. A new profile must add its sample here.
var profileSamples = map[string]string{
	"none":     "",
	"entra":    entraBlock,
	"cognito":  cognitoBlock,
	"okta":     oktaBlock,
	"auth0":    auth0Block,
	"google":   googleBlock,
	"keycloak": keycloakBlock,
	"apple":    appleWith(""),
	"b2c":      b2cWith(""),
	"adfs":     adfsBlock,
	"github":   githubBlock,
	// With the Identity Toolkit, so its routes are checked too.
	"firebase": firebaseWith(`"toolkit_client": "web"`) +
		`"clients": [{"client_id": "web", "client_secret": "s", "redirect_uris": ["http://app.test/cb"]}],`,
}

// ownPrefixes are IdPify's own paths, which no profile route may use.
var ownPrefixes = []string{"/static/", "/admin", "/account", "/login", "/logout", "/consent", "/device", "/saml/", "/test/",
	"/register", "/healthz", "/favicon.ico"}

// ownPrefixExceptions are the profile routes allowed under an own prefix,
// by profile and pattern: Google's device authorization endpoint sits
// beside IdPify's /device pages, which have no POST /device/code, and
// GitHub's beside IdPify's /login pages.
var ownPrefixExceptions = map[string]bool{"google POST " + googleDevicePath: true,
	// GitHub's OAuth paths sit beside IdPify's /login pages, which have
	// none of them.
	"github /login/oauth/authorize": true, "github POST /login/oauth/access_token": true, "github POST /login/device/code": true}

// TestProfileRoutesLiteral checks every registered profile's routes: literal
// patterns only, none under IdPify's own paths, none that clash with a root
// route (ServeMux would panic at start).
func TestProfileRoutesLiteral(t *testing.T) {
	t.Parallel()
	for name := range profiles {
		if _, ok := profileSamples[name]; !ok {
			t.Errorf("profile %q has no sample settings in profileSamples", name)
		}
	}
	for name, extra := range profileSamples {
		p := profiles[name]
		if p == nil {
			t.Errorf("sample for unregistered profile %q", name)
			continue
		}
		// All optional endpoints on, so every route the profile can
		// register is checked. New refuses a route that clashes with a
		// root route, naming the profile.
		srv, err := profileServer(t, extra+`"device_flow": {"enabled": true}, "registration": {"enabled": true}, "test_mode": {"api_key": "`+apiKey+`"},`)
		if err != nil {
			t.Errorf("profile %s: %v", name, err)
			continue
		}
		if srv.prof != p {
			t.Fatalf("%s: server runs profile %q", name, srv.prof.name)
		}
		for _, rt := range srv.profileRoutes() {
			_, path, _ := strings.Cut(rt.pattern, " ")
			if path == "" {
				path = rt.pattern
			}
			// {$} at the end only makes a pattern ending in a slash exact
			// (AD FS's trailing-slash paths); it is no wildcard.
			if strings.ContainsAny(strings.TrimSuffix(rt.pattern, "/{$}"), "{}") {
				t.Errorf("profile %s: pattern %q has a wildcard", name, rt.pattern)
			}
			for _, own := range ownPrefixes {
				if strings.HasPrefix(path, own) && !ownPrefixExceptions[name+" "+rt.pattern] {
					t.Errorf("profile %s: pattern %q is under IdPify's %s", name, rt.pattern, own)
				}
			}
		}
	}
}

// profileServer builds a server from a config file with extra top-level
// members, returning New's error.
func profileServer(t *testing.T, extra string) (*Server, error) {
	t.Helper()
	path := t.TempDir() + "/config.json"
	os.WriteFile(path, []byte(`{`+extra+` "issuer": "http://idp.test", "in_memory": true, "admin": {"username": "admin", "password": "admin-pass"}}`), 0o600)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Cleanup(srv.Close)
	}
	return srv, err
}

// Characterisation tests: with the tenant setting, these already held
// before the profile mechanism; they pin that the move keeps them.
func TestProfileOwnPaths(t *testing.T) {
	t.Parallel()
	e := newEnvJSON(t, entraBlock, nil)

	// Spec: emulation-profiles / Own paths unchanged (all profiles)
	for _, p := range []string{"/static/app.js", "/healthz", "/login", "/saml/metadata", "/.well-known/openid-configuration"} {
		if res, _ := e.browser().get(p); res.StatusCode != 200 {
			t.Errorf("%s under a profile: %d", p, res.StatusCode)
		}
	}
	if _, body := e.browser().get("/saml/metadata"); !strings.Contains(body, `entityID="`+e.ts.URL+`"`) {
		t.Error("SAML entity ID is not the configured issuer under a profile")
	}
	if d := e.discovery("/.well-known/openid-configuration"); d["authorization_endpoint"] != e.ts.URL+"/authorize" || d["token_endpoint"] != e.ts.URL+"/token" {
		t.Errorf("root discovery under a profile: %v %v", d["authorization_endpoint"], d["token_endpoint"])
	}

	// Spec: emulation-profiles / Look-alike paths (all profiles)
	for _, p := range []string{"/static/v2.0/.well-known/openid-configuration", "/account/oauth2/v2.0/authorize", "/" + tenant + "/oauth2/v2.0/authorize/extra"} {
		if res, _ := e.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s under a profile: %d", p, res.StatusCode)
		}
	}
	// The user realm path is a literal prefix: exactly one segment after it,
	// as with the {username} wildcard it replaced.
	for p, want := range map[string]int{"/common/userrealm/a": 200, "/common/userrealm/a%2Fb": 200, "/common/userrealm/": 404, "/common/userrealm/a/b": 404} {
		if res, _ := e.browser().get(p); res.StatusCode != want {
			t.Errorf("%s: %d, want %d", p, res.StatusCode, want)
		}
	}
	res, err := http.Post(e.ts.URL+"/"+tenant+"/oauth2/v2.0/token/extra", "application/x-www-form-urlencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("token look-alike: %d", res.StatusCode)
	}
}

// TestProfileClaimsKeepFaultClaims checks the claim-order rule: a profile's
// claims hook runs last but never touches the claims that carry the client
// faults, nor aud.
func TestProfileClaimsKeepFaultClaims(t *testing.T) {
	t.Parallel()
	// auth_time also marks a user's access token for introspection and
	// token exchange (accessTokenOfUser, exchange.go).
	reserved := []string{"iss", "exp", "iat", "nbf", "nonce", "at_hash", "c_hash", "sid", "aud", "auth_time"}
	user := &store.User{ID: "u-alice", Username: "alice", Email: "alice@x.test", Name: "Alice"}
	web := &store.Client{ID: "web"}
	api := &apiTarget{Client: &store.Client{ID: "api"}, Names: []string{"read"}}
	ctxs := map[string]claimCtx{
		"ID token":         {kind: claimsIDToken, user: user, client: web, scope: "openid"},
		"access token":     {kind: claimsAccessToken, user: user, client: web, scope: "openid"},
		"API access token": {kind: claimsAccessToken, user: user, client: web, api: api, scope: "read"},
		"app-only token":   {kind: claimsAccessToken, client: web, scope: ""},
		"userinfo":         {kind: claimsUserinfo, user: user, client: web, scope: "openid"},
	}
	for name, extra := range profileSamples {
		srv, err := profileServer(t, extra)
		if err != nil {
			t.Fatal(err)
		}
		for kind, c := range ctxs {
			m := map[string]any{}
			for _, k := range reserved {
				m[k] = "sentinel-" + k
			}
			srv.profileClaims(c, m)
			for _, k := range reserved {
				if m[k] != "sentinel-"+k {
					t.Errorf("profile %s, %s: claims hook changed %s to %v", name, kind, k, m[k])
				}
			}
		}
	}
}

// A profile fault may change iss and aud, but never auth_time: it is how
// introspection and token exchange tell a user's access token from an
// app-only one.
func TestProfileFaultsKeepAuthTime(t *testing.T) {
	t.Parallel()
	user := &store.User{ID: "u-alice", Username: "alice", Email: "alice@x.test", Name: "Alice"}
	for name, extra := range profileSamples {
		srv, err := profileServer(t, extra)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range srv.prof.faults {
			for _, kind := range []claimKind{claimsIDToken, claimsAccessToken, claimsUserinfo} {
				m := map[string]any{"auth_time": int64(1700000000), "sub": "u-alice"}
				srv.profileFault(claimCtx{kind: kind, user: user, client: &store.Client{ID: "web", Fault: f.Value}, scope: "openid"}, m)
				if m["auth_time"] != int64(1700000000) {
					t.Errorf("profile %s, fault %s, kind %v: auth_time is %v", name, f.Value, kind, m["auth_time"])
				}
			}
		}
	}
}

func TestLegacyEntraWarning(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Deprecation warning
	logged := func(extra string) []string {
		var buf bytes.Buffer
		newEnvLog(t, extra, nil, slog.New(slog.NewTextHandler(&buf, nil)))
		var warns []string
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, "level=WARN") {
				warns = append(warns, l)
			}
		}
		return warns
	}
	warns := logged(`"entra": {"tenant_id": "` + tenant + `"},`)
	if len(warns) != 1 || !strings.Contains(warns[0], "entra.tenant_id") || !strings.Contains(warns[0], "emulate.entra.tenant_id") {
		t.Fatalf("old form: warnings %q", warns)
	}
	if warns := logged(entraBlock); len(warns) != 0 {
		t.Fatalf("new form: warnings %q", warns)
	}
}

// instanceRow is the "Emulation profile" row of the overview's Instance card.
var instanceRow = regexp.MustCompile(`<dt>Emulation profile</dt><dd>([^<]*)`)

func TestProfileOverview(t *testing.T) {
	t.Parallel()
	// Spec: emulation-profiles / Profile on the overview (all profiles)
	e := newEnvJSON(t, entraBlock, nil)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != profiles["entra"].label || strings.TrimSpace(m[1]) != "Entra ID" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"Entra authority", "<code>" + e.ts.URL + "/" + tenant + "</code>", "Tenant discovery",
		"<code>" + e.ts.URL + "/" + tenant + "/v2.0/.well-known/openid-configuration</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Entra profile lacks %s", want)
		}
	}

	// Spec: emulation-profiles / No profile on the overview
	_, body = newEnv(t).browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "None" {
		t.Errorf("Instance card row without a profile: %v", m)
	}
	if strings.Contains(body, "Entra authority") {
		t.Error("overview without a profile shows an Entra authority")
	}

	// Spec: emulation-profiles / Not an administrator (all profiles)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Entra") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Entra"))
	}
}
