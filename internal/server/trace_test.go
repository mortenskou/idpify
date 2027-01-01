package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
)

// W3C Trace Context (openspec change trace-context).

const (
	traceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
	traceParent = "00-" + traceID + "-00f067aa0ba902b7-01"
)

// traceHeaders are a traceparent and, when not empty, a tracestate.
func traceHeaders(tp, ts string) map[string]string {
	h := map[string]string{"traceparent": tp}
	if ts != "" {
		h["tracestate"] = ts
	}
	return h
}

// headerTransport adds headers to every request.
type headerTransport struct {
	next http.RoundTripper
	h    map[string]string
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	for k, v := range t.h {
		r.Header.Set(k, v)
	}
	return t.next.RoundTrip(r)
}

// traced makes the browser send the headers with every request.
func (b *browser) traced(h map[string]string) *browser {
	next := b.c.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	b.c.Transport = headerTransport{next, h}
	return b
}

var outboundTraceparent = regexp.MustCompile(`^00-` + traceID + `-([0-9a-f]{16})-01$`)

// wantTrace checks that an outbound call's headers continue the trace:
// the trace ID and flags kept, a new non-zero parent ID, tracestate as
// sent.
func wantTrace(t *testing.T, what string, h http.Header, state string) {
	t.Helper()
	tp := h.Get("traceparent")
	m := outboundTraceparent.FindStringSubmatch(tp)
	if m == nil {
		t.Errorf("%s: traceparent %q does not continue trace %s", what, tp, traceID)
	} else if m[1] == "00f067aa0ba902b7" || m[1] == "0000000000000000" {
		t.Errorf("%s: parent ID %s is not a new one", what, m[1])
	}
	if got := h.Get("tracestate"); got != state {
		t.Errorf("%s: tracestate %q, want %q", what, got, state)
	}
}

// Spec: operation / Trace ID in the log
func TestTraceLogged(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, nil)
	res := e.callWith("GET", discoveryPath, traceHeaders(traceParent, ""))
	id := res.Header.Get("X-Request-Id")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if l := logLines(buf, "msg=http", "trace_id="+traceID, "request_id="+id); len(l) != 1 {
		t.Errorf("request lines: %q\nlog:\n%s", l, buf)
	}
}

// Spec: operation / Invalid traceparent ignored
func TestTraceInvalid(t *testing.T) {
	t.Parallel()
	e, buf := newLoggedEnv(t, slog.LevelInfo, nil)
	for _, tp := range []string{
		"ff-" + traceID + "-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-" + traceID + "-0000000000000000-01",
		"00-" + strings.ToUpper(traceID) + "-00f067aa0ba902b7-01",
		"00-" + traceID[1:] + "-00f067aa0ba902b7-01",
	} {
		if res := e.callWith("GET", discoveryPath, traceHeaders(tp, "vendor=abc")); res.StatusCode != 200 {
			t.Errorf("%s: status %d", tp, res.StatusCode)
		}
	}
	if strings.Contains(buf.String(), "trace_id") || strings.Contains(buf.String(), traceID[1:]) {
		t.Errorf("an invalid traceparent reached the log:\n%s", buf)
	}
}

// Spec: operation / Logout calls carry the trace
func TestTraceOutboundLogout(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil)
	p := newSOAPSP(t, "http://soap-t.test/metadata")
	e.addSOAPSP(p, nil)
	b, _ := e.samlSignIn(p.entity)
	b.code(webQuery)
	b.traced(traceHeaders(traceParent, "vendor=abc")).signOut("/logout")
	web.token(t)
	wantTrace(t, "logout token", web.received()[0].Header, "vendor=abc")
	p.request(e)
	wantTrace(t, "SOAP logout", p.received()[0].Header, "vendor=abc")
}

// Spec: operation / Provisioning calls carry the trace
func TestTraceOutboundSCIM(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	s := newSCIMEnv(t, f, nil, withAPI)
	req, _ := http.NewRequest("POST", s.ts.URL+"/test/users", strings.NewReader(`{"username": "bob", "password": "bob-pass"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("traceparent", traceParent)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 201 {
		t.Fatalf("create: %d", res.StatusCode)
	}
	got := f.received()
	if len(got) == 0 {
		t.Fatal("no SCIM requests")
	}
	for _, r := range got {
		wantTrace(t, r.line(), r.Header, "")
	}
}

// recorder answers body at path and keeps the headers of the last request.
type recorder struct {
	mu sync.Mutex
	h  http.Header
}

func (rc *recorder) serve(contentType string, body *string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rc.mu.Lock()
		rc.h = r.Header.Clone()
		rc.mu.Unlock()
		w.Header().Set("Content-Type", contentType)
		w.Write([]byte(*body))
	}
}

func (rc *recorder) header() http.Header {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.h == nil {
		return http.Header{}
	}
	return rc.h
}

// Spec: operation / Fetches carry the trace
func TestTraceOutboundFetch(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	var keys, obj = string(jwksOf(k)), ""
	var keyRec, objRec recorder
	app := newObjectApp(t, map[string]http.HandlerFunc{
		"/jwks":    keyRec.serve("application/json", &keys),
		"/req.jwt": objRec.serve("application/oauth-authz-req+jwt", &obj)})
	e := newEnvCfg(t, configs(uriClient("keyed", app.URL+"/jwks"), keyClient("api", k), withRequestURIs(app.URL+"/req.jwt")))

	form := withAssertion(url.Values{"grant_type": {"client_credentials"}}, e.assertion(k, "keyed"))
	req, _ := http.NewRequest("POST", e.ts.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("traceparent", traceParent)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("token: %d", res.StatusCode)
	}
	wantTrace(t, "key set fetch", keyRec.header(), "")

	obj = e.requestObject(k, "api")
	b, _ := e.signIn("alice", "alice-pass")
	b.traced(traceHeaders(traceParent, "")).get("/authorize?" + url.Values{"client_id": {"api"}, "request_uri": {app.URL + "/req.jwt"}}.Encode())
	wantTrace(t, "request object fetch", objRec.header(), "")
}

// Spec: operation / CIBA ping carries the trace
func TestTraceOutboundCIBA(t *testing.T) {
	t.Parallel()
	app := newPingApp(t)
	e := newEnvCfg(t, configs(withCIBAAPI, withPing("pinger", app, "")))
	id := e.pingStart("pinger", "notify-token")
	req, _ := http.NewRequest("POST", e.ts.URL+"/test/ciba/approve", strings.NewReader(`{"auth_req_id":"`+id+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("traceparent", traceParent)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatalf("approve: %d", res.StatusCode)
	}
	wantTrace(t, "ping", app.one(t).Header, "")
}

// Spec: operation / No trace without an incoming one
func TestTraceNoIncoming(t *testing.T) {
	t.Parallel()
	for _, h := range []map[string]string{nil, traceHeaders("00-"+strings.ToUpper(traceID)+"-00f067aa0ba902b7-01", "vendor=abc")} {
		web := newBCLApp(t)
		e := bclEnv(t, web, nil)
		b, _ := e.signIn("alice", "alice-pass")
		b.code(webQuery)
		if h != nil {
			b.traced(h)
		}
		b.signOut("/logout")
		web.token(t)
		got := web.received()[0].Header
		if got.Get("traceparent") != "" || got.Get("tracestate") != "" {
			t.Errorf("sent %v: logout token carried traceparent %q, tracestate %q", h, got.Get("traceparent"), got.Get("tracestate"))
		}
	}
}

// Spec: operation / Failed delivery logged with the request's IDs
func TestTraceFailedDeliveryLogged(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	web.set(func(a *bclApp) { a.status = 500 })
	e, buf := newLoggedEnv(t, slog.LevelInfo, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].BackchannelLogoutURI = web.uri()
			}
		}
	})
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	res, _ := b.traced(traceHeaders(traceParent, "")).signOut("/logout")
	id := res.Header.Get("X-Request-Id")
	if l := logLines(buf, `msg="back-channel logout not confirmed"`, "request_id="+id, "trace_id="+traceID); len(l) != 1 {
		t.Errorf("delivery lines: %q\nlog:\n%s", l, buf)
	}
}
