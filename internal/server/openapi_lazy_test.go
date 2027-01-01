package server

import "testing"

// The OpenAPI description is built when it is first asked for, not with
// every server (openspec change openapi-once).

// Spec: operation / The OpenAPI description is built on first use
// Not parallel: testing.AllocsPerRun refuses to run in a parallel test.
func TestOpenAPIBuiltOnFirstUse(t *testing.T) {
	e := newEnvCfg(t, withAPI)
	if a := testing.AllocsPerRun(5, func() { e.srv.handleTestOpenAPI() }); a > 50 {
		t.Fatalf("setting up GET /test/openapi.json made %v allocations: the 94 KB description is parsed for every server", a)
	}
	st, body := e.testAPIGet("/test/openapi.json", "")
	if st != 200 || len(body) < 10000 {
		t.Fatalf("GET /test/openapi.json: %d, %d bytes", st, len(body))
	}
}
