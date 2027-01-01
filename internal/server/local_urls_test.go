package server

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// Clients that registered themselves may not make IdPify call loopback,
// private or link-local addresses (openspec change registered-local-urls).

// Spec: oauth-clients / Registered URL at a local address
func TestRegistrationRefusesLocalURLs(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withRegistration(c); withCIBA(c) })
	for _, host := range []string{"127.0.0.1", "localhost", "app.localhost", "[::1]", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254", "[fe80::1]", "0.0.0.0", "100.100.100.200", "[::ffff:127.0.0.1]"} {
		u := "http://" + host + ":8080/x"
		for _, field := range []string{
			`"backchannel_logout_uri": "` + u + `"`,
			`"jwks_uri": "` + u + `", "token_endpoint_auth_method": "private_key_jwt"`,
			`"request_uris": ["` + u + `"]`,
			`"grant_types": ["urn:openid:params:grant-type:ciba"], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "` + u + `"`,
		} {
			body := `{"redirect_uris": ["http://app.test/cb"], ` + field + `}`
			if st, out := e.regCall("POST", "/register", "", body); st != 400 || out["error"] != "invalid_client_metadata" {
				t.Errorf("%s: %d %v", body, st, out)
			}
		}
	}
	// A public address is fine.
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris": ["http://app.test/cb"], "backchannel_logout_uri": "https://app.example/bcl", "grant_types": ["authorization_code", "urn:openid:params:grant-type:ciba"], "backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://app.example/ping"}`); st != 201 {
		t.Fatalf("public address: %d %v", st, out)
	}
}

// Spec: oauth-clients / Local URLs allowed by the operator
func TestRegistrationAllowLocalURLs(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withRegistration(c); c.Registration.AllowLocalURLs = true })
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris": ["http://app.test/cb"], "backchannel_logout_uri": "http://127.0.0.1:8080/bcl"}`); st != 201 {
		t.Fatalf("local URL with allow_local_urls: %d %v", st, out)
	}
}

// Spec: oauth-clients / Local address reached only at connect time
func TestRegisteredClientLocalDialRefused(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(ts.Close)
	k := rsaKey("k1")
	e := newEnvCfg(t, withRegistration)
	// As if the name had resolved to a public address at registration and
	// to a local one now: the stored client holds the local URL.
	c := &store.Client{ID: "reg", Name: "reg", RedirectURIs: []string{"http://reg.test/cb"}, AuthMethod: config.AuthPrivateKeyJWT,
		JWKSURI: ts.URL + "/jwks", Registration: &store.Registration{}}
	if err := e.srv.store.PutClient(c, true); err != nil {
		t.Fatal(err)
	}
	if st, out := e.token(withAssertion(clientCredentials(), e.assertion(k, "reg")), "", ""); st != 401 {
		t.Fatalf("assertion with keys at a local address: %d %v", st, out)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the local address got %d requests", n)
	}
	// A client from the configuration reaches the same address.
	e2 := newEnvCfg(t, uriClient("api", ts.URL+"/jwks"))
	e2.token(withAssertion(clientCredentials(), e2.assertion(k, "api")), "", "")
	if hits.Load() == 0 {
		t.Fatal("a configured client's jwks_uri was not fetched")
	}
}
