package config

import "testing"

// Spec: oauth-clients / Invalid request URIs refused
// (the configuration's half; registration is in internal/server)
func TestRequestURIsInConfig(t *testing.T) {
	client := func(uri string) string {
		return `{` + minimalAdmin + `, "clients": [{"client_id": "api", "client_secret": "s", "redirect_uris": ["http://a.test/cb"], "request_uris": ["` + uri + `"]}]}`
	}
	wantLoadErr(t, "ftp", client("ftp://app.test/r"), `"api"`, "request_uris", "ftp://app.test/r")
	wantLoadErr(t, "user info", client("https://user@app.test/r"), `"api"`, "request_uris")
	wantLoadErr(t, "relative", client("/r.jwt"), `"api"`, "request_uris")
	c, err := Load(writeConfig(t, client("https://app.test/r.jwt#v1")))
	if err != nil || len(c.Clients[0].RequestURIs) != 1 || c.Clients[0].RequestURIs[0] != "https://app.test/r.jwt#v1" {
		t.Fatalf("valid: %v %+v", err, c.Clients)
	}
}
