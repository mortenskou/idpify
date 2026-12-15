package server

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

const hsSecret = "hs-client-secret-0123456789-abcdefghij"

// secretClient adds a client_secret_jwt client hs.
func secretClient(c *config.Config) {
	c.Clients = append(c.Clients, config.ClientSeed{ClientID: "hs", Name: "hs", RedirectURIs: []string{"http://hs.test/cb"},
		ClientSecret: hsSecret, TokenEndpointAuthMethod: "client_secret_jwt"})
}

// hsAssertion is a valid client_secret_jwt assertion for id, MACed with
// secret; kv changes the claims as assertionClaims does.
func (e *env) hsAssertion(id, secret string, kv ...any) string {
	e.t.Helper()
	tok, err := jose.SignHMAC(e.assertionClaims(id, kv...), "JWT", "", []byte(secret))
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// rawJWT builds header.payload.signature with an arbitrary header and
// signature bytes.
func rawJWT(header, claims map[string]any, sig []byte) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc(h) + "." + enc(c) + "." + enc(sig)
}

// Spec: oauth-clients / Secret-signed assertion accepted
func TestSecretJWTAtTokenEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, secretClient)
	st, out := e.token(withAssertion(codeForm("hs", e.apiCode("hs")), e.hsAssertion("hs", hsSecret)), "", "")
	if st != 200 || out["access_token"] == nil || out["id_token"] == nil {
		t.Fatalf("code with an HS256 assertion: %d %v", st, out)
	}
	// Introspection takes it too.
	st, _, intro := e.call("POST", "/introspect", withAssertion(url.Values{"token": {out["access_token"].(string)}}, e.hsAssertion("hs", hsSecret)), nil)
	if st != 200 || intro["active"] != true {
		t.Fatalf("introspection: %d %v", st, intro)
	}
}

// Spec: oauth-clients / Wrong secret
func TestSecretJWTWrongSecret(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, secretClient)
	code := e.apiCode("hs")
	st, out := e.token(withAssertion(codeForm("hs", code), e.hsAssertion("hs", hsSecret+"x")), "", "")
	wantOAuthError(t, "wrong secret", st, out, 401, "invalid_client")
	if st, out := e.token(withAssertion(codeForm("hs", code), e.hsAssertion("hs", hsSecret)), "", ""); st != 200 {
		t.Fatalf("code after a refused assertion: %d %v", st, out)
	}
}

// Spec: oauth-clients / Claim and replay rules apply
func TestSecretJWTClaimsAndReplay(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, secretClient)
	a := e.hsAssertion("hs", hsSecret)
	if st, out := e.token(withAssertion(clientCredentials(), a), "", ""); st != 200 {
		t.Fatalf("first use: %d %v", st, out)
	}
	st, out := e.token(withAssertion(clientCredentials(), a), "", "")
	wantOAuthError(t, "replayed", st, out, 401, "invalid_client")
	st, out = e.token(withAssertion(clientCredentials(), e.hsAssertion("hs", hsSecret, "exp", 1000)), "", "")
	wantOAuthError(t, "expired", st, out, 401, "invalid_client")
	st, out = e.token(withAssertion(clientCredentials(), e.hsAssertion("hs", hsSecret, "aud", e.ts.URL+"/userinfo")), "", "")
	wantOAuthError(t, "userinfo audience", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / Other algorithms refused
func TestSecretJWTOtherAlgorithms(t *testing.T) {
	t.Parallel()
	k := rsaKey("k1")
	e := newEnvCfg(t, secretClient)
	claims := e.assertionClaims("hs")
	for name, tok := range map[string]string{
		"none":  rawJWT(map[string]any{"alg": "none"}, claims, nil),
		"HS384": rawJWT(map[string]any{"alg": "HS384"}, claims, make([]byte, 48)),
		"RS256": k.signJWT("RS256", nil, e.assertionClaims("hs")),
	} {
		st, out := e.token(withAssertion(clientCredentials(), tok), "", "")
		wantOAuthError(t, name, st, out, 401, "invalid_client")
	}
}

// Spec: oauth-clients / The secret itself refused
func TestSecretJWTClientSecretRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, secretClient)
	st, out := e.token(clientCredentials(), "hs", hsSecret)
	wantOAuthError(t, "basic", st, out, 401, "invalid_client")
	st, out = e.token(with(clientCredentials(), "client_id", "hs", "client_secret", hsSecret), "", "")
	wantOAuthError(t, "post", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / HS256 assertion from a secret client
func TestSecretJWTFromSecretClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	st, out := e.token(withAssertion(clientCredentials(), e.hsAssertion("web", "web-secret")), "", "")
	wantOAuthError(t, "HS256 from web", st, out, 401, "invalid_client")
}

// Spec: oauth-clients / Created in the admin UI
func TestSecretJWTAdminClient(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, csrf := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/new")
	if !strings.Contains(page, `value="client_secret_jwt"`) {
		t.Fatal("the form offers no Client secret JWT type")
	}
	res, _ := a.post("/admin/clients/new", url.Values{"csrf": {csrf}, "client_id": {"hs"}, "redirect_uris": {"http://hs.test/cb"},
		"type": {"client_secret_jwt"}})
	if res.StatusCode != 303 && res.StatusCode != 302 {
		t.Fatalf("save: %d", res.StatusCode)
	}
	c, err := e.srv.store.Client("hs")
	if err != nil || c.AuthMethod != "client_secret_jwt" || len(c.Secret) < 32 || c.Public {
		t.Fatalf("stored %+v %v", c, err)
	}
	if st, out := e.token(withAssertion(clientCredentials(), e.hsAssertion("hs", c.Secret)), "", ""); st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
	// The form shows the type again.
	if _, page := a.get("/admin/clients/hs"); !strings.Contains(page, `value="client_secret_jwt" selected`) {
		t.Error("the stored type is not selected")
	}
}

// Spec: oauth-clients / Registered with the method
func TestSecretJWTRegistration(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://reg.test/cb"],"token_endpoint_auth_method":"client_secret_jwt","grant_types":["authorization_code","client_credentials"]}`)
	secret, _ := out["client_secret"].(string)
	if st != 201 || out["token_endpoint_auth_method"] != "client_secret_jwt" || len(secret) < 32 {
		t.Fatalf("register: %d %v", st, out)
	}
	id := out["client_id"].(string)
	if st, out := e.token(withAssertion(clientCredentials(), e.hsAssertion(id, secret)), "", ""); st != 200 {
		t.Fatalf("client credentials: %d %v", st, out)
	}
	if st, out := e.token(clientCredentials(), id, secret); st != 401 {
		t.Fatalf("the secret itself: %d %v", st, out)
	}
}
