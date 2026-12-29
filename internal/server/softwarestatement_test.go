package server

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// Software statements in dynamic client registration (openspec change
// software-statements).

const dirIssuer = "https://dir.test"

// withDirectory enables registration trusting dirIssuer with the key.
func withDirectory(k *clientKey, required bool) func(*config.Config) {
	return func(c *config.Config) {
		c.Registration.Enabled = true
		c.Registration.SoftwareStatements.Issuers = []config.SoftwareStatementIssuer{{Issuer: dirIssuer, JWKS: jwksOf(k)}}
		c.Registration.SoftwareStatements.Required = required
	}
}

// statement signs a software statement with claims kv over the defaults.
func statement(k *clientKey, kv ...any) string {
	c := map[string]any{"iss": dirIssuer, "iat": time.Now().Unix(), "software_id": "app-1"}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return k.signJWT(k.alg(), map[string]any{"typ": "JWT"}, c)
}

func regBody(stmt string, extra string) string {
	b := `{"redirect_uris":["http://a.test/cb"],"client_name":"Body"` + extra
	if stmt != "" {
		b += `,"software_statement":"` + stmt + `"`
	}
	return b + `}`
}

// Spec: oauth-clients / Statement accepted
func TestSoftwareStatementAccepted(t *testing.T) {
	t.Parallel()
	k := rsaKey("dir")
	e := newEnvCfg(t, withDirectory(k, false))
	st := statement(k, "client_name", "Directory app", "redirect_uris", []string{"http://b.test/cb"}, "software_version", "2.1")
	code, out := e.regCall("POST", "/register", "", regBody(st, ""))
	if code != 201 || out["client_name"] != "Directory app" || jsonOf(out["redirect_uris"]) != `["http://b.test/cb"]` ||
		out["software_id"] != "app-1" || out["software_version"] != "2.1" || out["software_statement"] != st {
		t.Fatalf("register: %d %v", code, out)
	}
	code, read := e.regCall("GET", out["registration_client_uri"].(string), out["registration_access_token"].(string), "")
	if code != 200 || read["software_statement"] != st || read["software_id"] != "app-1" || read["client_name"] != "Directory app" {
		t.Fatalf("read: %d %v", code, read)
	}
}

// Spec: oauth-clients / Statement metadata checked
func TestSoftwareStatementMetadataChecked(t *testing.T) {
	t.Parallel()
	k := rsaKey("dir")
	e := newEnvCfg(t, withDirectory(k, false))
	n := len(e.srv.store.Clients())
	code, out := e.regCall("POST", "/register", "", regBody(statement(k, "redirect_uris", []string{"http://b.test/cb#x"}), ""))
	if code != 400 || out["error"] != "invalid_redirect_uri" || len(e.srv.store.Clients()) != n {
		t.Fatalf("register: %d %v", code, out)
	}
}

// Spec: oauth-clients / Statement in an update
func TestSoftwareStatementUpdate(t *testing.T) {
	t.Parallel()
	k := rsaKey("dir")
	e := newEnvCfg(t, withDirectory(k, false))
	code, out := e.regCall("POST", "/register", "", regBody("", ""))
	if code != 201 {
		t.Fatalf("register: %d %v", code, out)
	}
	uri, tok := out["registration_client_uri"].(string), out["registration_access_token"].(string)
	st := statement(k, "client_name", "Renamed")
	code, upd := e.regCall("PUT", uri, tok, `{"client_id":"`+out["client_id"].(string)+`","redirect_uris":["http://a.test/cb"],"software_statement":"`+st+`"}`)
	if code != 200 || upd["client_name"] != "Renamed" || upd["software_statement"] != st {
		t.Fatalf("update: %d %v", code, upd)
	}
}

// Spec: oauth-clients / Invalid statements
func TestSoftwareStatementInvalid(t *testing.T) {
	t.Parallel()
	k, other := rsaKey("dir"), rsaKey("other")
	other.kid = "dir"
	e := newEnvCfg(t, withDirectory(k, false))
	b64 := base64.RawURLEncoding
	claims, _ := json.Marshal(map[string]any{"iss": dirIssuer, "client_name": "x"})
	n := len(e.srv.store.Clients())
	for name, c := range map[string]struct{ stmt, code string }{
		"another key": {statement(other), "invalid_software_statement"},
		"alg none":    {b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + b64.EncodeToString(claims) + ".", "invalid_software_statement"},
		"no iss":      {statement(k, "iss", nil), "invalid_software_statement"},
		"expired":     {statement(k, "exp", time.Now().Add(-time.Hour).Unix()), "invalid_software_statement"},
		"not yet":     {statement(k, "nbf", time.Now().Add(time.Hour).Unix()), "invalid_software_statement"},
		"not a JWT":   {"garbage", "invalid_software_statement"},
		"other iss":   {statement(k, "iss", "https://other.test"), "unapproved_software_statement"},
	} {
		code, out := e.regCall("POST", "/register", "", regBody(c.stmt, ""))
		if code != 400 || out["error"] != c.code {
			t.Errorf("%s: %d %v, want 400 %s", name, code, out, c.code)
		}
	}
	if len(e.srv.store.Clients()) != n {
		t.Error("a refused registration stored a client")
	}
}

// Spec: oauth-clients / No trusted issuers
func TestSoftwareStatementNoIssuers(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	code, out := e.regCall("POST", "/register", "", regBody(statement(rsaKey("dir")), ""))
	if code != 400 || out["error"] != "unapproved_software_statement" {
		t.Fatalf("register: %d %v", code, out)
	}
}

// Spec: oauth-clients / Statement required
func TestSoftwareStatementRequired(t *testing.T) {
	t.Parallel()
	k := rsaKey("dir")
	e := newEnvCfg(t, withDirectory(k, true))
	code, out := e.regCall("POST", "/register", "", regBody("", ""))
	if code != 400 || out["error"] != "invalid_software_statement" || !strings.Contains(out["error_description"].(string), "software_statement") {
		t.Fatalf("without: %d %v", code, out)
	}
	if code, out = e.regCall("POST", "/register", "", regBody(statement(k), "")); code != 201 {
		t.Fatalf("with: %d %v", code, out)
	}
}
