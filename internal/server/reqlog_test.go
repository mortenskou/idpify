package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// Request IDs, the request line and refusal lines (openspec change
// logging-levels).

// newLoggedEnv is newEnvCfg with the log captured at level, in text.
func newLoggedEnv(t *testing.T, level slog.Level, mutate func(*config.Config)) (*env, *syncBuffer) {
	t.Helper()
	var buf syncBuffer
	return newEnvLog(t, "", mutate, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: level}))), &buf
}

// logLines are the log's lines that contain every one of parts.
func logLines(buf *syncBuffer, parts ...string) []string {
	var out []string
	for _, l := range strings.Split(buf.String(), "\n") {
		ok := l != ""
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			out = append(out, l)
		}
	}
	return out
}

// callWith sends a request with the given headers and returns the answer.
func (e *env) callWith(method, path string, header map[string]string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// Spec: operation / Request ID in the answer and the log
func TestRequestID(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, nil)
	res := e.callWith("GET", discoveryPath, nil)
	id := res.Header.Get("X-Request-Id")
	if id == "" {
		t.Fatal("no X-Request-Id")
	}
	if other := e.callWith("GET", discoveryPath, nil).Header.Get("X-Request-Id"); other == id {
		t.Errorf("two requests share the ID %s", id)
	}
	if l := logLines(buf, "msg=http", "path="+discoveryPath, "request_id="+id); len(l) != 1 {
		t.Errorf("request lines with the ID: %q\nlog:\n%s", l, buf)
	}
}

// Spec: operation / Incoming request ID kept
func TestRequestIDKept(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, withAPI)
	const id = "ci-run-42.step_7"
	// A handler's own log line carries the ID too.
	req, _ := http.NewRequest("POST", e.ts.URL+"/test/reset", nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("X-Request-Id", "reset-1")
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 204 {
		t.Fatalf("reset: %v %v", res, err)
	}
	if l := logLines(buf, `msg="test API reset"`, "request_id=reset-1"); len(l) != 1 {
		t.Errorf("reset lines: %q\nlog:\n%s", l, buf)
	}
	if got := e.callWith("GET", discoveryPath, map[string]string{"X-Request-Id": id}).Header.Get("X-Request-Id"); got != id {
		t.Fatalf("X-Request-Id %q, want %q", got, id)
	}
	if l := logLines(buf, "msg=http", "request_id="+id); len(l) != 1 {
		t.Errorf("request lines: %q", l)
	}
}

// Spec: operation / Unsafe incoming request ID replaced
func TestRequestIDUnsafe(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelDebug, nil)
	for _, sent := range []string{strings.Repeat("a", 65), `bad id"x`} {
		got := e.callWith("GET", discoveryPath, map[string]string{"X-Request-Id": sent}).Header.Get("X-Request-Id")
		if got == "" || got == sent {
			t.Errorf("sent %q, answer has %q", sent, got)
		}
		if strings.Contains(buf.String(), sent) {
			t.Errorf("the log holds the sent ID %q", sent)
		}
	}
}

// Spec: operation / Error page shows the request ID
func TestRequestIDOnErrorPage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	res, body := e.browser().get("/authorize?" + with(webQuery, "client_id", "nobody").Encode())
	id := res.Header.Get("X-Request-Id")
	if res.StatusCode != 400 || id == "" || !strings.Contains(body, id) {
		t.Fatalf("error page: %d, ID %q, body holds it: %v", res.StatusCode, id, strings.Contains(body, id))
	}
}

// Spec: operation / Request line by default
func TestRequestLine(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, nil)
	if st, out := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret"); st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
	e.browser().get("/authorize?" + with(webQuery, "state", "secret-state").Encode())
	if l := logLines(buf, "level=INFO", "msg=http", "method=POST", "path=/token", "status=200", "client_id=web", "request_id=", "dur="); len(l) != 1 {
		t.Errorf("token request line: %q\nlog:\n%s", l, buf)
	}
	if l := logLines(buf, "msg=http", "path=/authorize", "client_id=web"); len(l) != 1 {
		t.Errorf("authorize request line: %q", l)
	}
	if strings.Contains(buf.String(), "secret-state") {
		t.Error("the log holds the query string")
	}
}

// Spec: operation / Request lines switched off
func TestRequestLineOff(t *testing.T) {
	t.Parallel()
	off := false
	e, buf := newLoggedEnv(t, slog.LevelDebug, func(c *config.Config) { c.Log.Requests = &off })
	e.callWith("GET", discoveryPath, nil)
	e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "wrong-secret")
	if l := logLines(buf, "msg=http"); len(l) != 0 {
		t.Errorf("request lines: %q", l)
	}
	if l := logLines(buf, "level=DEBUG", "msg=refused", "status=401", "error=invalid_client"); len(l) != 1 {
		t.Errorf("refusal lines: %q\nlog:\n%s", l, buf)
	}
}

// Spec: operation / Token refusal explained
func TestRefusalLoggedToken(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelDebug, nil)
	_, challenge := pkce()
	code := e.webCode(with(webQuery, "code_challenge", challenge, "code_challenge_method", "S256"))
	req, _ := http.NewRequest("POST", e.ts.URL+"/token", strings.NewReader(with(webCodeForm(code), "code_verifier", strings.Repeat("w", 50)).Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("web", "web-secret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	id := res.Header.Get("X-Request-Id")
	if res.StatusCode != 400 || id == "" {
		t.Fatalf("redeem: %d, ID %q", res.StatusCode, id)
	}
	if l := logLines(buf, "level=DEBUG", "msg=refused", "status=400", "error=invalid_grant", `error_description="PKCE verification failed"`, "client_id=web", "request_id="+id); len(l) != 1 {
		t.Errorf("refusal lines: %q\nlog:\n%s", l, buf)
	}
}

// Spec: operation / Error redirect explained
func TestRefusalLoggedRedirect(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelDebug, withAPIs)
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.get("/authorize?" + with(webQuery, "scope", "api://api-b/delete").Encode())
	if cb := callbackParams(t, res); cb.Get("error") != "invalid_scope" {
		t.Fatalf("callback %v", cb)
	}
	if l := logLines(buf, "level=DEBUG", "msg=refused", "error=invalid_scope", "client_id=web"); len(l) != 1 {
		t.Errorf("refusal lines: %q\nlog:\n%s", l, buf)
	}
}

// Spec: operation / Wrong password explained without the password
func TestRefusalLoggedPassword(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelDebug, nil)
	b := e.browser()
	_, body := b.follow(b.get("/account"))
	const wrong = "canary-wrong-password"
	if res, _ := b.follow(b.password(body, "alice", wrong)); res.StatusCode != 401 {
		t.Fatalf("wrong password: %d", res.StatusCode)
	}
	if l := logLines(buf, "level=DEBUG", "msg=refused", "status=401", "error_description="); len(l) != 1 {
		t.Errorf("refusal lines: %q\nlog:\n%s", l, buf)
	}
	if strings.Contains(buf.String(), wrong) {
		t.Error("the log holds the password")
	}
}

// Spec: operation / Secrets never logged
func TestLogNoSecrets(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelDebug, func(c *config.Config) { c.TestMode.PasswordGrant = true })
	e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "canary-client-secret")
	_, pw := e.token(url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid offline_access"}}, "web", "web-secret")
	code := e.webCode(webQuery)
	_, tok := e.token(webCodeForm(code), "web", "web-secret")
	refresh, _ := pw["refresh_token"].(string)
	e.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, "web", "web-secret")
	e.token(url.Values{"grant_type": {"client_credentials"}, "client_id": {"web"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {"canary.assertion.value"}}, "", "")
	access, _ := tok["access_token"].(string)
	e.callWith("GET", "/userinfo", map[string]string{"Authorization": "Bearer " + access})
	e.callWith("GET", "/userinfo", map[string]string{"Authorization": "Bearer canary-bad-token"})
	log := buf.String()
	for name, v := range map[string]string{"client secret": "canary-client-secret", "good secret": "web-secret", "password": "alice-pass",
		"code": code, "refresh token": refresh, "assertion": "canary.assertion.value", "access token": access, "bad token": "canary-bad-token"} {
		if v == "" {
			t.Fatalf("%s is empty", name)
		}
		if strings.Contains(log, v) {
			t.Errorf("the log holds the %s", name)
		}
	}
	if len(logLines(buf, "msg=refused")) == 0 {
		t.Error("no refusal lines at all")
	}
}

// Spec: operation / No refusal lines at info
func TestRefusalNotAtInfo(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, nil)
	if st, _ := e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "wrong-secret"); st != 401 {
		t.Fatalf("status %d", st)
	}
	if l := logLines(buf, "level=DEBUG"); len(l) != 0 {
		t.Errorf("debug lines at info: %q", l)
	}
}
