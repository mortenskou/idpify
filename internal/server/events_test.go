package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The test API's event feed (openspec change test-events).

type testEvent struct {
	ID        int64          `json:"id"`
	Time      string         `json:"time"`
	Type      string         `json:"type"`
	User      string         `json:"user"`
	Client    string         `json:"client"`
	RequestID string         `json:"request_id"`
	Detail    map[string]any `json:"detail"`
}

type eventsAnswer struct {
	Events []testEvent `json:"events"`
	Next   int64       `json:"next"`
	Missed bool        `json:"missed"`
}

// eventsOf asks GET /test/events with the query and fails unless it
// answers 200.
func (e *env) eventsOf(query string) eventsAnswer {
	e.t.Helper()
	st, body := e.testAPIGet("/test/events?"+query, apiKey)
	if st != 200 {
		e.t.Fatalf("events %s: %d %s", query, st, body)
	}
	var a eventsAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		e.t.Fatalf("events: %v\n%s", err, body)
	}
	return a
}

// ofType are the events of the type.
func ofType(evs []testEvent, typ string) []testEvent {
	var out []testEvent
	for _, ev := range evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

// Spec: operation / Sign-in and tokens recorded
func TestEventsSignInAndTokens(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	b := e.browser()
	_, page := b.follow(b.get("/authorize?" + webQuery.Encode()))
	res, _ := b.follow(b.password(page, "alice", "alice-pass"))
	code := callbackParams(t, res).Get("code")
	_, tok := e.token(webCodeForm(code), "web", "web-secret")
	evs := e.eventsOf("").Events
	var signIn, issued *testEvent
	for i := range evs {
		switch ev := &evs[i]; {
		case ev.Type == "sign_in" && ev.Client == "web" && signIn == nil:
			signIn = ev
		case ev.Type == "token_issued" && issued == nil:
			issued = ev
		}
	}
	if signIn == nil || issued == nil {
		t.Fatalf("events: %+v", evs)
	}
	if signIn.User != "alice" || signIn.Detail["amr"] == nil || strings.Join(toStrings(signIn.Detail["amr"]), ",") != "pwd" {
		t.Errorf("sign_in %+v", signIn)
	}
	if issued.User != "alice" || issued.Client != "web" || issued.Detail["grant"] != "authorization_code" || issued.RequestID == "" || issued.ID <= signIn.ID {
		t.Errorf("token_issued %+v after sign_in %d", issued, signIn.ID)
	}
	raw, _ := json.Marshal(evs)
	for name, v := range map[string]string{"code": code, "access token": tok["access_token"].(string), "ID token": tok["id_token"].(string)} {
		if strings.Contains(string(raw), v) {
			t.Errorf("an event holds the %s", name)
		}
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, x.(string))
		}
	}
	return out
}

// Spec: operation / Logout, SAML, CIBA, provisioning and outage events recorded
func TestEventsOtherTypes(t *testing.T) {
	t.Parallel()
	f := newFakeSCIM(t)
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAPI, withCIBA, scimConfig(f, nil, seededUsers))
	p := newSOAPSP(t, "http://soap-ev.test/metadata")
	e.addSOAPSP(p, nil)
	b, _ := e.samlSignIn(p.entity)
	b.code(webQuery)
	b.signOut("/logout")
	e.cibaStart("openid")
	if st, body := e.testAPICall("POST", "/test/users", apiKey, `{"username": "zoe", "password": "zoe-pass"}`); st != 201 {
		t.Fatalf("create user: %d %s", st, body)
	}
	if st, body := e.testAPICall("POST", "/test/outages", apiKey, `{"endpoints": ["token"], "mode": "status", "status": 503}`); st != 201 {
		t.Fatalf("outage: %d %s", st, body)
	}
	e.token(url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")

	evs := e.eventsOf("").Events
	check := func(typ string, ok func(testEvent) bool) {
		t.Helper()
		for _, ev := range ofType(evs, typ) {
			if ok(ev) {
				return
			}
		}
		t.Errorf("no matching %s event in %+v", typ, ofType(evs, typ))
	}
	check("logout_token_sent", func(ev testEvent) bool {
		return ev.Client == "web" && ev.User == "alice" && ev.Detail["status"] == float64(200)
	})
	check("saml_logout_sent", func(ev testEvent) bool {
		return ev.Client == p.entity && ev.Detail["binding"] == "soap" && ev.Detail["confirmed"] == true
	})
	check("ciba_request", func(ev testEvent) bool { return ev.User == "alice" && ev.Client != "" })
	check("provisioning_request", func(ev testEvent) bool {
		return ev.Client == "app" && ev.Detail["method"] == "POST" && ev.Detail["path"] == "/Users" && ev.Detail["status"] == float64(201)
	})
	check("outage_used", func(ev testEvent) bool { return ev.Detail["endpoint"] == "token" && ev.Detail["mode"] == "status" })
}

// Spec: operation / No events without the test API
func TestEventsOffWithoutAPI(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn("alice", "alice-pass")
	if e.srv.events != nil {
		t.Error("events are recorded without the test API")
	}
	if res := e.callWith("GET", "/test/events", nil); res.StatusCode != 404 {
		t.Errorf("/test/events: %d", res.StatusCode)
	}
}

// Spec: operation / Events filtered
func TestEventsFiltered(t *testing.T) {
	t.Parallel()
	e := bclEnv(t, nil, nil, withAPI)
	for _, who := range [][2]string{{"alice", "web"}, {"bob", "web"}, {"alice", "api"}} {
		if st, out := e.testAPICall("POST", "/test/token", apiKey, `{"client_id": "`+who[1]+`", "username": "`+who[0]+`"}`); st != 200 {
			t.Fatalf("%v: %d %s", who, st, out)
		}
	}
	evs := e.eventsOf("type=token_issued&user=alice&client=web").Events
	if len(evs) != 1 || evs[0].User != "alice" || evs[0].Client != "web" {
		t.Errorf("filtered: %+v", evs)
	}
	if evs := e.eventsOf("type=sign_in,token_issued&user=bob").Events; len(evs) != 1 || evs[0].User != "bob" {
		t.Errorf("bob: %+v", evs)
	}
}

// Spec: operation / Long poll answers when the event happens
func TestEventsLongPoll(t *testing.T) {
	t.Parallel()
	web := newBCLApp(t)
	e := bclEnv(t, web, nil, withAPI)
	b, _ := e.signIn("alice", "alice-pass")
	b.code(webQuery)
	after := e.eventsOf("").Next
	got := make(chan eventsAnswer, 1)
	start := time.Now()
	go func() { got <- e.eventsOf(fmt.Sprintf("type=logout_token_sent&wait=10s&after=%d", after)) }()
	time.Sleep(200 * time.Millisecond)
	b.signOut("/logout")
	a := <-got
	if len(a.Events) != 1 || a.Events[0].Client != "web" || a.Next != a.Events[0].ID {
		t.Fatalf("answer %+v", a)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the answer took %s", d)
	}
}

// Spec: operation / Long poll ends empty
func TestEventsLongPollEmpty(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.signIn("alice", "alice-pass")
	before := e.eventsOf("").Next
	start := time.Now()
	a := e.eventsOf(fmt.Sprintf("type=ciba_request&wait=1s&after=%d", before))
	if d := time.Since(start); d < 900*time.Millisecond || d > 5*time.Second {
		t.Errorf("waited %s", d)
	}
	if len(a.Events) != 0 || a.Next != before {
		t.Errorf("answer %+v, want none and next %d", a, before)
	}
}

// readSSE reads n events from an event stream.
func readSSE(t *testing.T, r *bufio.Reader, n int) []map[string]string {
	t.Helper()
	var out []map[string]string
	cur := map[string]string{}
	for len(out) < n {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream: %v after %v", err, out)
		}
		line = strings.TrimRight(line, "\n")
		switch {
		case line == "":
			if len(cur) > 0 {
				out = append(out, cur)
				cur = map[string]string{}
			}
		case strings.HasPrefix(line, ":"):
		default:
			k, v, _ := strings.Cut(line, ": ")
			cur[k] = v
		}
	}
	return out
}

// openStream opens the event stream with the headers.
func (e *env) openStream(query string, h map[string]string) (*http.Response, *bufio.Reader) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/test/events/stream?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		e.t.Fatalf("stream: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	return res, bufio.NewReader(res.Body)
}

// Spec: operation / Event stream
func TestEventsStream(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	_, r := e.openStream("type=sign_in", nil)
	e.signIn("alice", "alice-pass")
	e.signIn("alice", "alice-pass")
	got := readSSE(t, r, 2)
	var first testEvent
	if err := json.Unmarshal([]byte(got[0]["data"]), &first); err != nil || first.User != "alice" || got[0]["event"] != "sign_in" || got[0]["id"] != fmt.Sprint(first.ID) {
		t.Fatalf("first message %v (%v)", got[0], err)
	}
	_, r2 := e.openStream("type=sign_in", map[string]string{"Last-Event-ID": got[0]["id"]})
	again := readSSE(t, r2, 1)
	if again[0]["id"] != got[1]["id"] || again[0]["data"] != got[1]["data"] {
		t.Errorf("resumed with %v, want %v", again[0], got[1])
	}
}

// Spec: operation / Reset empties the events
func TestEventsReset(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.signIn("alice", "alice-pass")
	n := e.eventsOf("").Next
	if st, _ := e.testAPI("/test/reset", apiKey, ""); st != 204 {
		t.Fatalf("reset: %d", st)
	}
	e.signIn("alice", "alice-pass")
	evs := e.eventsOf("").Events
	if len(evs) != 1 || evs[0].ID <= n {
		t.Errorf("after reset: %+v, want one event after %d", evs, n)
	}
}

// Spec: operation / Missed events reported
func TestEventsMissed(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	e.srv.events.mu.Lock()
	e.srv.events.cap = 3
	e.srv.events.mu.Unlock()
	for range 5 {
		e.signIn("alice", "alice-pass")
	}
	a := e.eventsOf("after=1")
	if !a.Missed || len(a.Events) != 3 || a.Events[0].ID != 3 {
		t.Errorf("answer %+v", a)
	}
	if a := e.eventsOf("after=2"); a.Missed {
		t.Error("after=2 misses nothing, yet says missed")
	}
}

// Spec: operation / Refused event requests
func TestEventsRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAPI)
	if st, _ := e.testAPIGet("/test/events", ""); st != 401 {
		t.Errorf("without the key: %d", st)
	}
	for q, want := range map[string]string{"wait=2m": "wait", "wait=soon": "wait", "after=-1": "after", "type=sign_up": "sign_up"} {
		st, body := e.testAPIGet("/test/events?"+q, apiKey)
		if st != 400 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", q, st, body)
		}
	}
}
