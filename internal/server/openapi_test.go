package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/docs"
	"github.com/mortenskou/idpify/internal/config"
)

// getOpenAPI gets /test/openapi.json without a key.
func (e *env) getOpenAPI() (int, string, []byte) {
	e.t.Helper()
	res, err := http.Get(e.ts.URL + "/test/openapi.json")
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Content-Type"), b
}

func TestOpenAPIServed(t *testing.T) {
	t.Parallel()
	// Spec: operation / Description served
	e := newEnvCfg(t, withAPI)
	st, ct, b := e.getOpenAPI()
	if st != 200 || ct != "application/json" {
		t.Fatalf("GET /test/openapi.json: %d %q", st, ct)
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
		Servers []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Security []map[string][]string `json:"security"`
		Paths    map[string]map[string]struct {
			Security *[]map[string][]string `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI != "3.1.0" || len(doc.Servers) != 1 || doc.Servers[0].URL != e.srv.cfg.Issuer {
		t.Errorf("openapi %q, servers %+v, want the issuer %s", doc.OpenAPI, doc.Servers, e.srv.cfg.Issuer)
	}
	reset, ok := doc.Paths["/test/reset"]["post"]
	if !ok {
		t.Fatal("no operation for POST /test/reset")
	}
	// The top-level security applies unless the operation sets its own.
	keyed := len(doc.Security) == 1 && doc.Security[0]["testApiKey"] != nil
	if reset.Security != nil {
		keyed = len(*reset.Security) == 1 && (*reset.Security)[0]["testApiKey"] != nil
	}
	if !keyed {
		t.Error("POST /test/reset does not require the bearer key")
	}

	// Spec: operation / Description without the test API
	if st, _, _ := newEnv(t).getOpenAPI(); st != 404 {
		t.Errorf("without a test API key: %d", st)
	}
}

// openAPIOp is one operation of the description, with what the checks read.
type openAPIOp struct {
	method, path string
	op           map[string]any
	keyed        bool
}

func (o openAPIOp) name() string { return strings.ToUpper(o.method) + " " + o.path }

var openAPIMethods = []string{"get", "put", "post", "patch", "delete"}

// openAPIOps lists the description's operations, sorted.
func openAPIOps(doc map[string]any) []openAPIOp {
	topKeyed := len(asList(doc["security"])) > 0
	var out []openAPIOp
	for path, item := range asMap(doc["paths"]) {
		for _, m := range openAPIMethods {
			op, ok := asMap(item)[m].(map[string]any)
			if !ok {
				continue
			}
			keyed := topKeyed
			if sec, ok := op["security"]; ok {
				keyed = len(asList(sec)) > 0
			}
			out = append(out, openAPIOp{m, path, op, keyed})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name() < out[j].name() })
	return out
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func asList(v any) []any         { l, _ := v.([]any); return l }

var rePathParam = regexp.MustCompile(`\{([^}]+)\}`)

// checkOpenAPI checks the rules of the description that the tests rely on
// and returns one problem per line, each naming the operation.
func checkOpenAPI(b []byte) []string {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return []string{err.Error()}
	}
	var out []string
	if doc["openapi"] != "3.1.0" {
		out = append(out, fmt.Sprintf("openapi is %v, want 3.1.0", doc["openapi"]))
	}
	if asMap(asMap(asMap(doc["components"])["securitySchemes"])["testApiKey"])["scheme"] != "bearer" {
		out = append(out, "no bearer security scheme testApiKey")
	}
	for _, sec := range asList(doc["security"]) {
		for name := range asMap(sec) {
			if name != "testApiKey" {
				out = append(out, "top-level security names "+name)
			}
		}
	}
	ids := map[string]string{}
	for _, o := range openAPIOps(doc) {
		n := o.name()
		if !strings.HasPrefix(o.path, "/test/") {
			out = append(out, n+": not a test API path")
		}
		id, _ := o.op["operationId"].(string)
		switch {
		case id == "":
			out = append(out, n+": no operationId")
		case ids[id] != "":
			out = append(out, fmt.Sprintf("%s: operationId %q is also %s's", n, id, ids[id]))
		default:
			ids[id] = n
		}
		if s, _ := o.op["summary"].(string); s == "" {
			out = append(out, n+": no summary")
		}
		// Path parameters: exactly the path's, each required.
		want := map[string]bool{}
		for _, m := range rePathParam.FindAllStringSubmatch(o.path, -1) {
			want[m[1]] = true
		}
		got := map[string]bool{}
		params := append(asList(asMap(asMap(doc["paths"])[o.path])["parameters"]), asList(o.op["parameters"])...)
		for _, p := range params {
			p = resolveRef(doc, p)
			if asMap(p)["in"] != "path" {
				continue
			}
			name, _ := asMap(p)["name"].(string)
			if !want[name] {
				out = append(out, fmt.Sprintf("%s: path parameter %q is not in the path", n, name))
			}
			if asMap(p)["required"] != true {
				out = append(out, fmt.Sprintf("%s: path parameter %q is not required", n, name))
			}
			got[name] = true
		}
		for name := range want {
			if !got[name] {
				out = append(out, fmt.Sprintf("%s: path parameter %q is not declared", n, name))
			}
		}
		success := false
		for code := range asMap(o.op["responses"]) {
			if code[0] == '2' || code[0] == '3' {
				success = true
			}
		}
		if !success {
			out = append(out, n+": no success answer")
		}
		if _, ok := asMap(o.op["responses"])["401"]; o.keyed && !ok {
			out = append(out, n+": needs the key but has no 401 answer")
		}
	}
	// Every $ref resolves.
	var walk func(at string, v any)
	walk = func(at string, v any) {
		switch v := v.(type) {
		case map[string]any:
			if ref, ok := v["$ref"].(string); ok && resolvePointer(doc, ref) == nil {
				out = append(out, fmt.Sprintf("%s: $ref %q does not resolve", at, ref))
			}
			for k, x := range v {
				walk(at+"/"+k, x)
			}
		case []any:
			for i, x := range v {
				walk(fmt.Sprintf("%s/%d", at, i), x)
			}
		}
	}
	walk("", doc)
	sort.Strings(out)
	return out
}

// resolveRef returns what a {"$ref": ...} names, or v itself.
func resolveRef(doc map[string]any, v any) any {
	if ref, ok := asMap(v)["$ref"].(string); ok {
		return resolvePointer(doc, ref)
	}
	return v
}

// resolvePointer follows a local JSON pointer (#/a/b), or returns nil.
func resolvePointer(doc map[string]any, ref string) any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var cur any = doc
	for _, part := range strings.Split(ref[2:], "/") {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		if cur, ok = m[part]; !ok {
			return nil
		}
	}
	return cur
}

func TestOpenAPIStructure(t *testing.T) {
	t.Parallel()
	// Spec: operation / Description well formed
	for _, p := range checkOpenAPI(docs.TestAPIOpenAPI) {
		t.Error(p)
	}
}

func TestOpenAPICheckerRefuses(t *testing.T) {
	t.Parallel()
	// Spec: operation / Description well formed
	base := func(paths string) []byte {
		return []byte(`{"openapi": "3.1.0", "security": [{"testApiKey": []}],
		  "components": {"securitySchemes": {"testApiKey": {"type": "http", "scheme": "bearer"}}},
		  "paths": {` + paths + `}}`)
	}
	ok := `"responses": {"204": {"description": "x"}, "401": {"description": "x"}}`
	if p := checkOpenAPI(base(`"/test/a/{id}": {"post": {"operationId": "a", "summary": "A",
	  "parameters": [{"name": "id", "in": "path", "required": true}], ` + ok + `}}`)); len(p) != 0 {
		t.Fatalf("a good document: %v", p)
	}
	for _, c := range []struct{ paths, want string }{
		{`"/test/a": {"post": {"operationId": "x", "summary": "A", ` + ok + `}, "get": {"operationId": "x", "summary": "B", ` + ok + `}}`, `POST /test/a: operationId "x" is also GET /test/a's`},
		{`"/test/a": {"post": {"summary": "A", ` + ok + `}}`, "POST /test/a: no operationId"},
		{`"/test/a": {"post": {"operationId": "a", ` + ok + `}}`, "POST /test/a: no summary"},
		{`"/test/a/{id}": {"post": {"operationId": "a", "summary": "A", ` + ok + `}}`, `POST /test/a/{id}: path parameter "id" is not declared`},
		{`"/test/a": {"post": {"operationId": "a", "summary": "A", "parameters": [{"name": "id", "in": "path", "required": true}], ` + ok + `}}`, `POST /test/a: path parameter "id" is not in the path`},
		{`"/test/a/{id}": {"post": {"operationId": "a", "summary": "A", "parameters": [{"name": "id", "in": "path"}], ` + ok + `}}`, `POST /test/a/{id}: path parameter "id" is not required`},
		{`"/test/a": {"post": {"operationId": "a", "summary": "A", "responses": {"400": {"description": "x"}, "401": {"description": "x"}}}}`, "POST /test/a: no success answer"},
		{`"/test/a": {"post": {"operationId": "a", "summary": "A", "responses": {"204": {"description": "x"}}}}`, "POST /test/a: needs the key but has no 401 answer"},
		{`"/test/a": {"post": {"operationId": "a", "summary": "A", "responses": {"204": {"$ref": "#/components/responses/Nope"}, "401": {"description": "x"}}}}`, `$ref "#/components/responses/Nope" does not resolve`},
		{`"/other": {"post": {"operationId": "a", "summary": "A", ` + ok + `}}`, "POST /other: not a test API path"},
	} {
		p := strings.Join(checkOpenAPI(base(c.paths)), "\n")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: got %q, want %q", c.paths, p, c.want)
		}
	}
	// A keyless operation needs no 401.
	if p := checkOpenAPI(base(`"/test/a": {"get": {"operationId": "a", "summary": "A", "security": [], "responses": {"303": {"description": "x"}}}}`)); len(p) != 0 {
		t.Errorf("a keyless operation: %v", p)
	}
}

// describedOps is the description's operations as "METHOD path".
func describedOps(t *testing.T) map[string]openAPIOp {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(docs.TestAPIOpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]openAPIOp{}
	for _, o := range openAPIOps(doc) {
		out[o.name()] = o
	}
	return out
}

var reTestRoute = regexp.MustCompile(`HandleFunc\("((?:GET|POST|PUT|PATCH|DELETE) /test/[^"]*)"`)

// registeredTestRoutes scans the server's Go files for the test API's
// route patterns.
func registeredTestRoutes(t *testing.T) map[string]bool {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	out := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reTestRoute.FindAllSubmatch(b, -1) {
			out[string(m[1])] = true
		}
	}
	if len(out) < 40 {
		t.Fatalf("found only %d test API routes; has the registration changed?", len(out))
	}
	return out
}

func TestOpenAPIRoutes(t *testing.T) {
	t.Parallel()
	// Spec: operation / Every endpoint described
	ops := describedOps(t)
	routes := registeredTestRoutes(t)
	for r := range routes {
		if _, ok := ops[r]; !ok {
			t.Errorf("%s is registered but not described", r)
		}
	}
	// Some routes exist only with their feature on.
	e := newEnvCfg(t, func(c *config.Config) { withAPI(c); withCIBA(c) })
	for name, o := range ops {
		if !routes[name] {
			t.Errorf("%s is described but not registered", name)
			continue
		}
		path := rePathParam.ReplaceAllString(o.path, "x")
		req, _ := http.NewRequest(strings.ToUpper(o.method), e.ts.URL+path, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		switch {
		case o.keyed && res.StatusCode != 401:
			t.Errorf("%s without the key: %d, want 401", name, res.StatusCode)
		case !o.keyed && (res.StatusCode == 401 || res.StatusCode == 404 || res.StatusCode == 405):
			t.Errorf("%s is described as keyless but answers %d without the key", name, res.StatusCode)
		}
	}
}

// reDocsEndpoint finds an endpoint in a table row's first cell, without its
// query string.
var reDocsEndpoint = regexp.MustCompile("`((?:GET|POST|PUT|PATCH|DELETE) /test/[^`?]*)[^`]*`")

func TestOpenAPIDocs(t *testing.T) {
	t.Parallel()
	// Spec: operation / Description and docs agree
	rows := map[string]bool{}
	for _, f := range []string{"../../docs/test-api.md", "../../docs/provisioning.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(b)) {
			if !strings.HasPrefix(line, "| `") {
				continue
			}
			first, _, _ := strings.Cut(line[2:], " | ")
			for _, m := range reDocsEndpoint.FindAllStringSubmatch(first, -1) {
				rows[m[1]] = true
			}
		}
	}
	ops := describedOps(t)
	for name := range ops {
		if !rows[name] {
			t.Errorf("%s has no row in the test API tables of docs/", name)
		}
	}
	for r := range rows {
		if _, ok := ops[r]; !ok {
			t.Errorf("the docs' row %s is not described", r)
		}
	}
}
