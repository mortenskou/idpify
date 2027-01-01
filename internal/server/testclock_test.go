package server

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/totp"
)

// The test clock (openspec change test-clock).

// clockAnswer is GET /test/clock's answer.
type clockAnswer struct {
	Now           time.Time `json:"now"`
	Offset        string    `json:"offset"`
	OffsetSeconds int64     `json:"offset_seconds"`
}

func (e *env) apiClock() clockAnswer {
	e.t.Helper()
	st, body := e.testAPICall("GET", "/test/clock", apiKey, "")
	if st != 200 {
		e.t.Fatalf("GET /test/clock: %d %s", st, body)
	}
	var a clockAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		e.t.Fatalf("GET /test/clock: %v in %s", err, body)
	}
	return a
}

// advance moves the test clock forward by d (a Go duration).
func (e *env) advance(d string) {
	e.t.Helper()
	if st, body := e.testAPICall("POST", "/test/clock", apiKey, `{"advance": "`+d+`"}`); st != 200 {
		e.t.Fatalf("advance %s: %d %s", d, st, body)
	}
}

func TestTestClockAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if a := e.apiClock(); a.OffsetSeconds != 0 || a.Now.Sub(time.Now()).Abs() > time.Minute {
		t.Fatalf("initial clock %+v", a)
	}
	e.advance("1h")
	st, body := e.testAPICall("POST", "/test/clock", apiKey, `{"advance": "30m"}`)
	var a clockAnswer
	json.Unmarshal([]byte(body), &a)
	// Spec: operation / Clock moved forward
	if st != 200 || a.OffsetSeconds != 5400 || a.Now.Before(time.Now().Add(90*time.Minute-time.Second)) || a.Offset != "1h30m0s" {
		t.Fatalf("second move: %d %s", st, body)
	}
	if g := e.apiClock(); g.OffsetSeconds != 5400 {
		t.Fatalf("GET after moves: %+v", g)
	}

	e.testAPICall("DELETE", "/test/clock", apiKey, "")
	for _, b := range []string{`{}`, `{"advance": "0s"}`, `{"advance": "-1h"}`, `{"advance": "soon"}`, `{"advance": "87601h"}`, `{"advance": "1h", "to": "x"}`, `not json`} {
		st, body := e.testAPICall("POST", "/test/clock", apiKey, b)
		// Spec: operation / Refused moves
		if st != 400 {
			t.Fatalf("%s: %d %s", b, st, body)
		}
	}
	if g := e.apiClock(); g.OffsetSeconds != 0 {
		t.Fatalf("refused moves moved the clock: %+v", g)
	}

	e.advance("1h")
	if st, body := e.testAPICall("DELETE", "/test/clock", apiKey, ""); st != 204 {
		t.Fatalf("DELETE: %d %s", st, body)
	}
	// Spec: operation / Back to real time
	if g := e.apiClock(); g.OffsetSeconds != 0 {
		t.Fatalf("after DELETE: %+v", g)
	}
	e.advance("1h")
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	if g := e.apiClock(); g.OffsetSeconds != 0 {
		t.Fatalf("after reset: %+v", g)
	}

	st, body = e.testAPICall("POST", "/test/clock", "", `{"advance": "1h"}`)
	// Spec: operation / Clock needs the key
	if st != 401 || e.apiClock().OffsetSeconds != 0 {
		t.Fatalf("without the key: %d %s", st, body)
	}
	if !strings.Contains(e.apiClock().Offset, "0s") {
		t.Fatalf("offset text %q", e.apiClock().Offset)
	}
}

func TestTestClockExpiry(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) {
		withAPI(c)
		c.Lockout = &config.Lockout{Attempts: 2, Duration: config.Duration{Duration: time.Minute}}
	})

	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(webQuery)
	e.advance("10m")
	st, out := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	// Spec: operation / Code expired by the clock
	wantOAuthError(t, "code after 10m", st, out, 400, "invalid_grant")
	e.testAPICall("DELETE", "/test/clock", apiKey, "")

	b, _ = e.signIn("alice", "alice-pass")
	e.advance("9h")
	// Spec: operation / Session expired by the clock
	if b.signedIn() {
		t.Fatal("session alive after 9h")
	}
	e.testAPICall("DELETE", "/test/clock", apiKey, "")

	_, tok := e.webTokens(with(webQuery, "scope", "openid offline_access"))
	at, rt := tok["access_token"].(string), tok["refresh_token"].(string)
	if st, _ := e.userinfo(at); st != 200 || e.introspect(at)["active"] != true {
		t.Fatalf("access token before the move: %d", st)
	}
	e.advance("2h")
	st, _ = e.userinfo(at)
	// Spec: operation / Access token expired by the clock
	if st != 401 || e.introspect(at)["active"] != false {
		t.Fatalf("access token after 2h: userinfo %d, introspection %v", st, e.introspect(at))
	}
	e.advance("23h")
	st, out = e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
	// Spec: operation / Refresh token expired by the clock
	wantOAuthError(t, "refresh after 25h", st, out, 400, "invalid_grant")
	e.testAPICall("DELETE", "/test/clock", apiKey, "")

	if st, body := e.testAPICall("POST", "/test/users/alice/lock", apiKey, ""); st != 200 {
		t.Fatalf("lock: %d %s", st, body)
	}
	if e.canLogIn("alice", "alice-pass") {
		t.Fatal("signed in while locked")
	}
	e.advance("2m")
	// Spec: operation / Lockout ended by the clock
	if !e.canLogIn("alice", "alice-pass") {
		t.Fatal("still locked after 2m")
	}
}

func TestTestClockRotation(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRotation(24*time.Hour, 0))
	k1, _ := e.publishedKeys()
	e.advance("25h")
	e.srv.rotationTick()
	k2, _ := e.publishedKeys()
	// Spec: operation / Scheduled rotation by the clock
	if len(k2) != 2 || k2[1] != k1[0] || k2[0] == k1[0] {
		t.Fatalf("after 25h: %v, want a new key and %v", k2, k1)
	}
}

// jwtClaimsOf decodes a JWT's claims without checking it.
func jwtClaimsOf(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", tok)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTestClockWrites(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.advance("2h")
	later := time.Now().Add(2*time.Hour - time.Minute)

	_, tok := e.webTokens(webQuery)
	c := jwtClaimsOf(t, tok["id_token"].(string))
	// Spec: operation / ID token issued at the moved time
	for _, k := range []string{"iat", "auth_time"} {
		if v, _ := c[k].(float64); int64(v) < later.Unix() {
			t.Fatalf("%s %v is not 2 hours ahead", k, c[k])
		}
	}

	b, _ := e.signIn("alice", "alice-pass")
	_, body := b.follow(b.get("/saml/sso?" + url.Values{"SAMLRequest": {deflateB64(authnRequest("_c1", "", ""))}}.Encode()))
	_, xml, _ := samlResponse(t, body)
	for _, re := range []string{`<samlp:Response [^>]*IssueInstant="([^"]+)"`, `<saml:Conditions [^>]*NotOnOrAfter="([^"]+)"`} {
		m := regexp.MustCompile(re).FindStringSubmatch(xml)
		if m == nil {
			t.Fatalf("no %s in %s", re, xml)
		}
		at, err := time.Parse(time.RFC3339, m[1])
		// Spec: operation / SAML response at the moved time
		if err != nil || at.Before(later) {
			t.Fatalf("%s: %s is not 2 hours ahead", re, m[1])
		}
	}
}

func TestTestClockSAMLError(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.advance("2h")
	later := time.Now().Add(2*time.Hour - time.Minute)
	b := e.browser()
	_, body := b.follow(b.get(ssoURL(authnRequest("_p1", `IsPassive="true"`, ""), "")))
	_, xml, _ := samlResponse(t, body)
	m := regexp.MustCompile(`<samlp:Response [^>]*IssueInstant="([^"]+)"`).FindStringSubmatch(xml)
	if m == nil || !strings.Contains(xml, saml.StatusNoPassive) {
		t.Fatalf("no NoPassive response: %s", xml)
	}
	at, err := time.Parse(time.RFC3339, m[1])
	// Spec: operation / SAML response at the moved time
	if err != nil || at.Before(later) {
		t.Fatalf("error response IssueInstant %s is not 2 hours ahead", m[1])
	}
}

func TestTestClockTOTP(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.advance("1h")
	b, flow := e.startLogin("/login")
	b.follow(b.post("/login", url.Values{"flow": {flow}, "username": {"bob"}, "password": {"bob-pass"}}))
	real, _ := totp.Code(bobSeed, time.Now())
	moved, _ := totp.Code(bobSeed, time.Now().Add(time.Hour))
	res, _ := b.post("/login/totp", url.Values{"flow": {flow}, "code": {real}})
	// Spec: operation / TOTP by the moved clock
	if res.StatusCode != 401 {
		t.Fatalf("the real time's code: %d, want 401", res.StatusCode)
	}
	b.follow(b.post("/login/totp", url.Values{"flow": {flow}, "code": {moved}}))
	if !b.signedIn() {
		t.Fatal("the moved time's code was refused")
	}
}

func TestTestClockAppJWTs(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); keyClient("api", k)(c) })
	e.advance("1h")
	cc := url.Values{"grant_type": {"client_credentials"}}
	st, out := e.token(withAssertion(cc, e.assertion(k, "api")), "", "")
	// Spec: operation / Client assertion with a moved clock
	if st != 200 || out["access_token"] == nil {
		t.Fatalf("assertion at real time: %d %v", st, out)
	}
	dk := rsaKey("d1")
	st, _, out = e.dpopToken("/token", cc, "web", "web-secret", e.proof(dk, "POST", "/token"))
	// Spec: operation / DPoP proof with a moved clock
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("DPoP proof at real time: %d %v", st, out)
	}
	old := e.assertion(k, "api", "iat", time.Now().Add(-10*time.Minute).Unix(), "exp", time.Now().Add(-time.Minute).Unix())
	st, out = e.token(withAssertion(cc, old), "", "")
	// Spec: operation / Expired client assertion with a moved clock
	wantOAuthError(t, "expired assertion", st, out, 401, "invalid_client")
}

// TestNoWallClock keeps the server and SAML packages on the server's
// clock: a time.Now, time.Since or time.Until outside these places would
// ignore the test clock. Each entry is a file and the line's text after
// trimming.
func TestNoWallClock(t *testing.T) {
	t.Parallel()
	allowed := map[string]bool{
		// Generated certificates keep real time.
		"keys.go: SerialNumber:          big.NewInt(time.Now().UnixNano()),": true,
		"keys.go: NotBefore:             time.Now().Add(-time.Hour),":        true,
		"keys.go: NotAfter:              time.Now().AddDate(10, 0, 0),":      true,
		"keys.go: SerialNumber: big.NewInt(time.Now().UnixNano()),":          true,
		"keys.go: NotBefore:    time.Now().Add(-time.Hour),":                 true,
		"keys.go: NotAfter:     time.Now().AddDate(2, 0, 0),":                true,
		// Set while the server is built, before any move.
		"seed.go: u.TOTPEnrolledAt = time.Now().UTC()": true,
		"server.go: rotated := time.Now()":             true,
		// Request durations and the UI's "ago" are about the machine's time.
		"server.go: start := time.Now()":                                            true,
		`server.go: s.logRequest(r, sw, time.Since(start).Round(time.Millisecond))`: true,
		// A connection deadline is the network's time, which the test clock does not move.
		"events.go: _ = rc.SetWriteDeadline(time.Now().Add(q.wait + 10*time.Second))": true,
		"server.go: d := time.Since(t).Round(time.Second)":                            true,
		// The base clock, and the default of a cache made outside New.
		"testclock.go: return time.Now()": true,
		"server.go: return time.Now()":    true,
		// A response built without ResponseParams.Now (the server always
		// sets it), and a service provider's own NotOnOrAfter.
		"../saml/idp.go: now = time.Now()": true,
		"../saml/logout.go: if t, err := time.Parse(time.RFC3339, r.NotOnOrAfter); err == nil && time.Now().After(t.Add(time.Minute)) {": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// The SAML builders write what the server gives them.
	samlFiles, err := filepath.Glob("../saml/*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, samlFiles...)
	re := regexp.MustCompile(`time\.(Now|Since|Until)\(`)
	var found []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if re.MatchString(line) && !allowed[f+": "+line] {
				found = append(found, f+": "+line)
			}
		}
	}
	if len(found) > 0 {
		t.Fatalf("wall-clock time outside the allow-list (use s.now(), or s.realNow() for an app's own times):\n%s", strings.Join(found, "\n"))
	}
}
