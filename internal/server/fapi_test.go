package server

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/store"
)

// FAPI 2.0 clients (openspec change fapi2-mode).

// fapiKey is the FAPI client's assertion and request object key (PS256);
// fapiRedirect its redirect URI.
var fapiKey = rsaKey("fapi-bank")

const fapiRedirect = "https://bank.test/cb"

// fapiClient is FAPI client id in mode with fapiKey, an https redirect
// URI and PS256 tokens.
func fapiClient(id, mode string) config.ClientSeed {
	return config.ClientSeed{ClientID: id, Name: id, FAPI: mode, RedirectURIs: []string{fapiRedirect},
		TokenEndpointAuthMethod: config.AuthPrivateKeyJWT, JWKS: jwksOf(fapiKey),
		IDTokenAlg: "PS256", AccessTokenAlg: "PS256", AuthorizationAlg: "PS256"}
}

// newFAPIEnv is a test server over TLS with PS256, ES256 and EdDSA enabled,
// the test API, and FAPI client "bank" (Security Profile); mutate adjusts
// the config after that.
func newFAPIEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvServing(t, true, `"tls": {"self_signed": true}, "signing": {"algorithms": ["RS256", "PS256", "ES256", "EdDSA"]},`,
		func(c *config.Config) {
			withAPI(c)
			c.Clients = append(c.Clients, fapiClient("bank", config.FAPI2))
			if mutate != nil {
				mutate(c)
			}
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// Spec: oauth-clients / FAPI client in the configuration
func TestFAPIAdminPages(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	a, _ := e.signIn("admin", "admin-pass")
	_, body := a.get("/admin/clients")
	row := body[strings.Index(body, `href="/admin/clients/bank"`):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, "FAPI 2.0") {
		t.Errorf("the client list does not mark bank as FAPI 2.0: %s", row)
	}
	if web := body[strings.Index(body, `href="/admin/clients/web"`):]; strings.Contains(web[:strings.Index(web, "</tr>")], "FAPI") {
		t.Error("the client list marks web as FAPI")
	}
	_, body = a.get("/admin/clients/bank")
	if !strings.Contains(body, `<option value="2.0" selected>FAPI 2.0 Security Profile</option>`) ||
		!strings.Contains(body, `<option value="2.0-message-signing" >FAPI 2.0 Security Profile with Message Signing</option>`) {
		t.Errorf("the client page does not show the FAPI select with 2.0 chosen")
	}
}

// Spec: oauth-clients / Admin form refuses a FAPI client that does not fit
func TestFAPIAdminFormRefuses(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "mfa": {"optional"}, "fapi": {"2.0"}})
	if res.StatusCode != 400 || !strings.Contains(body, "private_key_jwt") || !strings.Contains(body, "FAPI 2.0 needs token_endpoint_auth_method") {
		t.Errorf("FAPI on a secret client: %d", res.StatusCode)
	}
	if c, _ := e.srv.store.Client("web"); c.FAPI != "" {
		t.Errorf("web stored with fapi %q", c.FAPI)
	}
	// An unknown value is refused too.
	res, _ = a.post("/admin/clients/bank", url.Values{"csrf": {csrf}, "redirect_uris": {fapiRedirect}, "mfa": {"optional"}, "type": {config.AuthPrivateKeyJWT},
		"jwks": {string(jwksOf(fapiKey))}, "id_token_signed_response_alg": {"PS256"}, "access_token_signed_response_alg": {"PS256"}, "fapi": {"1.0"}})
	if res.StatusCode != 400 {
		t.Errorf("fapi 1.0: %d", res.StatusCode)
	}
	// A FAPI client that fits is saved, and turning FAPI off is saved.
	for _, mode := range []string{config.FAPI2MessageSigning, ""} {
		res, _ = a.post("/admin/clients/bank", url.Values{"csrf": {csrf}, "redirect_uris": {fapiRedirect}, "mfa": {"optional"}, "type": {config.AuthPrivateKeyJWT},
			"jwks": {string(jwksOf(fapiKey))}, "id_token_signed_response_alg": {"PS256"}, "access_token_signed_response_alg": {"PS256"},
			"authorization_signed_response_alg": {"ES256"}, "fapi": {mode}})
		wantRedirect(t, "save "+mode, res, "/admin/clients/bank?msg=saved")
		if c, _ := e.srv.store.Client("bank"); c.FAPI != mode {
			t.Errorf("bank stored with fapi %q, want %q", c.FAPI, mode)
		}
	}
}

// Spec: oauth-clients / Test API refuses a FAPI client that does not fit
func TestFAPITestAPI(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"fapi": "2.0"}`)
	if st != 400 || !strings.Contains(body, "token_endpoint_auth_method") {
		t.Errorf("FAPI on a secret client: %d %s", st, body)
	}
	if c, _ := e.srv.store.Client("web"); c.FAPI != "" {
		t.Errorf("web stored with fapi %q", c.FAPI)
	}
	st, body = e.testAPICall("PATCH", "/test/clients/bank", apiKey, `{"fapi": "2.0-message-signing"}`)
	if c, _ := e.srv.store.Client("bank"); st != 204 || c.FAPI != config.FAPI2MessageSigning {
		t.Errorf("message signing: %d %s, stored %q", st, body, c.FAPI)
	}
	st, _ = e.testAPICall("PATCH", "/test/clients/bank", apiKey, `{"fapi": ""}`)
	if c, _ := e.srv.store.Client("bank"); st != 204 || c.FAPI != "" {
		t.Errorf("FAPI off: %d, stored %q", st, c.FAPI)
	}
}

// Spec: oauth-clients / Registration cannot set FAPI
func TestFAPIRegistration(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, withRegistration)
	md, _ := json.Marshal(map[string]any{"redirect_uris": []string{"https://reg.test/cb"}, "fapi": "2.0"})
	st, out := e.regCall("POST", "/register", "", string(md))
	if st != 201 {
		t.Fatalf("register: %d %v", st, out)
	}
	if _, ok := out["fapi"]; ok {
		t.Errorf("registration answer carries fapi: %v", out)
	}
	if c, _ := e.srv.store.Client(out["client_id"].(string)); c.FAPI != "" {
		t.Errorf("registered client has fapi %q", c.FAPI)
	}
}

// A stored FAPI client that no longer fits (here: the issuer is now http)
// stops startup.
func TestFAPIStoredClientChecked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	c := &store.Client{ID: "bank", FAPI: config.FAPI2, RedirectURIs: []string{fapiRedirect}, AuthMethod: config.AuthPrivateKeyJWT,
		JWKS: jwksOf(fapiKey), IDTokenAlg: "RS256", AccessTokenAlg: "RS256"}
	if err := e.srv.store.PutClient(c, true); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.checkStoredClientAlgs(); err == nil || !strings.Contains(err.Error(), `"bank"`) || !strings.Contains(err.Error(), "https issuer") {
		t.Errorf("stored FAPI client under an http issuer: %v", err)
	}
}

// ---- requests ----

// fapiPost posts form to path over TLS, with the DPoP proof when set and
// the client certificate when cert is set, and returns the status, headers
// and JSON body.
func (e *env) fapiPost(path string, form url.Values, proof string, cert *tls.Certificate) (int, http.Header, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	res, err := e.certClient(cert).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, res.Header, out
}

// fapiAssertion is a PS256 assertion for client id with aud the issuer as
// a string; kv changes its claims.
func (e *env) fapiAssertion(id string, kv ...any) string {
	return fapiKey.signJWT("PS256", nil, e.assertionClaims(id, kv...))
}

// fapiAuth adds client id's PS256 assertion to form.
func (e *env) fapiAuth(id string, form url.Values) url.Values {
	return withAssertion(with(form, "client_id", id), e.fapiAssertion(id))
}

// fapiPushForm is a valid pushed request for a FAPI client: code, the
// redirect URI and PKCE S256; kv changes it (an empty value removes it).
func fapiPushForm(kv ...string) url.Values {
	_, challenge := pkce()
	f := url.Values{"response_type": {"code"}, "redirect_uri": {fapiRedirect}, "scope": {"openid offline_access"}, "state": {"f1"},
		"nonce": {"n1"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "" {
			f.Del(kv[i])
		} else {
			f.Set(kv[i], kv[i+1])
		}
	}
	return f
}

// fapiPush pushes form for client id with its assertion.
func (e *env) fapiPush(id string, form url.Values) (int, map[string]any) {
	e.t.Helper()
	st, _, out := e.fapiPost("/par", e.fapiAuth(id, form), "", nil)
	return st, out
}

// fapiCallback signs alice in, uses client id's pushed request_uri and
// returns the callback's parameters.
func (e *env) fapiCallback(id, requestURI string) url.Values {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {id}, "request_uri": {requestURI}}.Encode()))
	return callbackParams(e.t, res)
}

// fapiCode pushes a valid request for id, signs alice in and returns the
// code.
func (e *env) fapiCode(id string) string {
	e.t.Helper()
	st, out := e.fapiPush(id, fapiPushForm())
	uri, _ := out["request_uri"].(string)
	if st != 201 || uri == "" {
		e.t.Fatalf("push: %d %v", st, out)
	}
	cb := e.fapiCallback(id, uri)
	if cb.Get("code") == "" {
		e.t.Fatalf("no code: %v", cb)
	}
	return cb.Get("code")
}

// fapiRedeem is the code grant form for client id with its assertion and
// the PKCE verifier.
func (e *env) fapiRedeem(id, code string) url.Values {
	verifier, _ := pkce()
	return e.fapiAuth(id, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {fapiRedirect}, "code_verifier": {verifier}})
}

// Spec: oauth-clients / FAPI authorization succeeds
func TestFAPIAuthorizationSucceeds(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	st, out := e.fapiPush("bank", fapiPushForm())
	if st != 201 {
		t.Fatalf("push: %d %v", st, out)
	}
	cb := e.fapiCallback("bank", out["request_uri"].(string))
	if cb.Get("code") == "" || cb.Get("iss") != e.srv.oidcIssuer || cb.Get("state") != "f1" {
		t.Errorf("callback %v", cb)
	}
}

// Spec: oauth-clients / Plain authorization request refused
func TestFAPIPlainRequestRefused(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	q := with(fapiPushForm(), "client_id", "bank")
	res, body := e.browser().get("/authorize?" + q.Encode())
	if strings.Contains(body, `name="password"`) {
		t.Fatal("a sign-in page was shown")
	}
	cb := callbackParams(t, res)
	if cb.Get("error") != "invalid_request" || !strings.HasPrefix(res.Header.Get("Location"), fapiRedirect) {
		t.Errorf("plain request: %s", res.Header.Get("Location"))
	}
}

// Spec: oauth-clients / Pushed request without PKCE or with plain PKCE refused
// Spec: oauth-clients / Pushed request without redirect URI refused
// Spec: oauth-clients / Other response types refused
func TestFAPIPushRefusals(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	for name, c := range map[string]struct {
		form url.Values
		code string
		desc string
	}{
		"no PKCE":         {fapiPushForm("code_challenge", "", "code_challenge_method", ""), "invalid_request", "S256"},
		"plain PKCE":      {fapiPushForm("code_challenge_method", "plain"), "invalid_request", "S256"},
		"no redirect URI": {fapiPushForm("redirect_uri", ""), "invalid_request", "redirect_uri"},
		"code id_token":   {fapiPushForm("response_type", "code id_token"), "", ""},
		"token":           {fapiPushForm("response_type", "token"), "", ""},
	} {
		st, out := e.fapiPush("bank", c.form)
		if st != 400 || out["request_uri"] != nil {
			t.Errorf("%s: %d %v", name, st, out)
			continue
		}
		if c.code != "" && out["error"] != c.code {
			t.Errorf("%s: error %v, want %s", name, out["error"], c.code)
		}
		if d, _ := out["error_description"].(string); !strings.Contains(d, c.desc) {
			t.Errorf("%s: description %q does not mention %q", name, d, c.desc)
		}
	}
}

// Spec: oauth-clients / Code lifetime
func TestFAPICodeLifetime(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	code := e.fapiCode("bank")
	e.advance("61s")
	st, _, out := e.fapiPost("/token", e.fapiRedeem("bank", code), e.proof(dpopEC(), "POST", "/token"), nil)
	wantOAuthError(t, "code after 61 seconds", st, out, 400, "invalid_grant")
}

// Spec: oauth-clients / Ordinary clients unchanged
func TestFAPIOrdinaryClientsUnchanged(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	q := url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"},
		"code_challenge": {"plain-verifier-0123456789012345678901234567890123"}, "code_challenge_method": {"plain"}}
	code := b.code(q)
	st, _, out := e.fapiPost("/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"},
		"client_id": {"web"}, "client_secret": {"web-secret"}, "code_verifier": {"plain-verifier-0123456789012345678901234567890123"}}, "", nil)
	if st != 200 || out["token_type"] != "Bearer" {
		t.Fatalf("web: %d %v", st, out)
	}
	if c := e.accessCnf(out); c != nil {
		t.Errorf("web's token is bound: %v", c)
	}
}

// ---- client authentication ----

// Spec: oauth-clients / Issuer as audience accepted
// Spec: oauth-clients / Endpoint URL or array as audience refused
// Spec: oauth-clients / RS256 assertion refused
func TestFAPIClientAssertion(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	cc := url.Values{"grant_type": {"client_credentials"}, "client_id": {"bank"}}
	for name, c := range map[string]struct {
		assertion string
		desc      string
	}{
		"endpoint URL": {e.fapiAssertion("bank", "aud", e.ts.URL+"/token"), "the issuer as a string"},
		"array":        {e.fapiAssertion("bank", "aud", []string{e.ts.URL}), "the issuer as a string"},
		"RS256":        {fapiKey.signJWT("RS256", nil, e.assertionClaims("bank", "jti", "rs256-jti")), "PS256, ES256 or EdDSA"},
	} {
		st, _, out := e.fapiPost("/token", withAssertion(cc, c.assertion), e.proof(dpopEC(), "POST", "/token"), nil)
		wantOAuthError(t, name, st, out, 401, "invalid_client")
		if d, _ := out["error_description"].(string); !strings.Contains(d, c.desc) {
			t.Errorf("%s: description %q does not mention %q", name, d, c.desc)
		}
	}
	// The refused RS256 assertion's jti was not recorded: the same jti
	// in a PS256 assertion is accepted.
	st, _, out := e.fapiPost("/token", withAssertion(cc, e.fapiAssertion("bank", "jti", "rs256-jti")), e.proof(dpopEC(), "POST", "/token"), nil)
	if st != 200 {
		t.Fatalf("PS256 assertion with the issuer as aud: %d %v", st, out)
	}
	// At /par too.
	st, _, out = e.fapiPost("/par", withAssertion(with(fapiPushForm(), "client_id", "bank"), e.fapiAssertion("bank", "aud", e.ts.URL+"/par")), "", nil)
	wantOAuthError(t, "endpoint URL at /par", st, out, 401, "invalid_client")

	// A FAPI client with a secret, which only a hand-edited store can
	// hold, cannot authenticate with it.
	if err := e.srv.store.PutClient(&store.Client{ID: "edited", FAPI: config.FAPI2, Secret: "edited-secret", RedirectURIs: []string{fapiRedirect}}, true); err != nil {
		t.Fatal(err)
	}
	st, _, out = e.fapiPost("/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"edited"}, "client_secret": {"edited-secret"}}, e.proof(dpopEC(), "POST", "/token"), nil)
	wantOAuthError(t, "secret of a FAPI client", st, out, 401, "invalid_client")
}

// ---- sender-constrained tokens ----

// newFAPIMTLSEnv is newFAPIEnv over a listener that asks for client
// certificates from ca, with FAPI client "mtls-bank" (tls_client_auth,
// CN=svc,O=Example, no binding switch of its own).
func newFAPIMTLSEnv(t *testing.T, ca *testCA) *env {
	t.Helper()
	return newEnvServing(t, true, `"tls": {"self_signed": true, "client_certificates": true, "client_ca": "`+ca.path+`"}, "signing": {"algorithms": ["RS256", "PS256", "ES256", "EdDSA"]},`,
		func(c *config.Config) {
			withAPI(c)
			m := mtlsClient("mtls-bank", config.SubjectDN, "CN=svc,O=Example")
			m.FAPI, m.RedirectURIs, m.IDTokenAlg, m.AccessTokenAlg = config.FAPI2, []string{fapiRedirect}, "ES256", "ES256"
			c.Clients = append(c.Clients, fapiClient("bank", config.FAPI2), m)
		}, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// Spec: oauth-clients / DPoP-bound tokens
func TestFAPIDPoPBound(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	k := dpopEC()
	st, _, out := e.fapiPost("/token", e.fapiRedeem("bank", e.fapiCode("bank")), e.proof(k, "POST", "/token"), nil)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("redeem: %d %v", st, out)
	}
	if cnf := e.accessCnf(out); cnf["jkt"] != k.thumb() {
		t.Errorf("cnf %v, want jkt %s", cnf, k.thumb())
	}
}

// Spec: oauth-clients / Certificate-bound tokens
func TestFAPICertificateBound(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "Test CA")
	e := newFAPIMTLSEnv(t, ca)
	cert := ca.leaf(t, nil)
	st, _, out := e.fapiPost("/par", with(fapiPushForm(), "client_id", "mtls-bank"), "", cert)
	if st != 201 {
		t.Fatalf("push: %d %v", st, out)
	}
	cb := e.fapiCallback("mtls-bank", out["request_uri"].(string))
	verifier, _ := pkce()
	st, _, out = e.fapiPost("/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"mtls-bank"}, "code": {cb.Get("code")},
		"redirect_uri": {fapiRedirect}, "code_verifier": {verifier}}, "", cert)
	if st != 200 {
		t.Fatalf("redeem: %d %v", st, out)
	}
	if cnf := e.accessCnf(out); cnf["x5t#S256"] != thumb(cert) {
		t.Errorf("cnf %v, want x5t#S256 %s", cnf, thumb(cert))
	}
}

// Spec: oauth-clients / Unbound token refused
// Spec: oauth-clients / RS256 DPoP proof refused
func TestFAPIUnboundRefused(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	code := e.fapiCode("bank")
	st, _, out := e.fapiPost("/token", e.fapiRedeem("bank", code), "", nil)
	wantOAuthError(t, "no proof, no certificate", st, out, 400, "invalid_request")
	if d, _ := out["error_description"].(string); !strings.Contains(d, "DPoP proof or a client certificate") {
		t.Errorf("description %q", d)
	}
	rs := dpopRSA("fapi")
	st, _, out = e.fapiPost("/token", e.fapiRedeem("bank", code), e.proof(rs, "POST", "/token"), nil)
	wantOAuthError(t, "RS256 proof", st, out, 400, "invalid_dpop_proof")
	// Neither refusal used the code up.
	st, _, out = e.fapiPost("/token", e.fapiRedeem("bank", code), e.proof(dpopEC(), "POST", "/token"), nil)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Errorf("redeem with an ES256 proof: %d %v", st, out)
	}
}

// Spec: oauth-clients / Client credentials are bound too
func TestFAPIClientCredentialsBound(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	cc := func() url.Values { return e.fapiAuth("bank", url.Values{"grant_type": {"client_credentials"}}) }
	st, _, out := e.fapiPost("/token", cc(), e.proof(edKeyProof(), "POST", "/token"), nil)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Fatalf("with an EdDSA proof: %d %v", st, out)
	}
	st, _, out = e.fapiPost("/token", cc(), "", nil)
	wantOAuthError(t, "without a proof", st, out, 400, "invalid_request")
}

// edKeyProof is an Ed25519 DPoP key without kid.
func edKeyProof() *clientKey { k := edKey(""); return k }

// ---- grants and APIs ----

// Spec: oauth-clients / Grants outside FAPI refused
func TestFAPIGrantsRefused(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, func(c *config.Config) {
		c.TestMode.PasswordGrant, c.DeviceFlow.Enabled, c.CIBA.Enabled = true, true, true
	})
	proof := func(path string) string { return e.proof(dpopEC(), "POST", path) }
	st, _, out := e.fapiPost("/token", e.fapiAuth("bank", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}), proof("/token"), nil)
	wantOAuthError(t, "password grant", st, out, 400, "unauthorized_client")
	st, _, out = e.fapiPost("/device_authorization", e.fapiAuth("bank", url.Values{"scope": {"openid"}}), "", nil)
	wantOAuthError(t, "device authorization", st, out, 400, "unauthorized_client")
	st, _, out = e.fapiPost("/bc-authorize", e.fapiAuth("bank", url.Values{"scope": {"openid"}, "login_hint": {"alice"}}), "", nil)
	wantOAuthError(t, "CIBA request", st, out, 400, "unauthorized_client")
	// Another client keeps them.
	st, _, out = e.fapiPost("/device_authorization", url.Values{"client_id": {"web"}, "client_secret": {"web-secret"}, "scope": {"openid"}}, "", nil)
	if st != 200 {
		t.Errorf("device authorization for web: %d %v", st, out)
	}
}

// Spec: oauth-clients / API with a non-FAPI algorithm refused
func TestFAPIAPIAlgorithm(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "ledger", ClientSecret: "ledger-secret", RedirectURIs: []string{"https://ledger.test/cb"}, APIScopes: []string{"read"}},
			config.ClientSeed{ClientID: "vault", ClientSecret: "vault-secret", RedirectURIs: []string{"https://vault.test/cb"}, APIScopes: []string{"read"}, AccessTokenAlg: "ES256"})
	})
	st, out := e.fapiPush("bank", fapiPushForm("scope", "openid api://ledger/read"))
	wantOAuthError(t, "RS256 API at /par", st, out, 400, "invalid_scope")
	if d, _ := out["error_description"].(string); !strings.Contains(d, "RS256") || !strings.Contains(d, "ledger") {
		t.Errorf("description %q", d)
	}
	st, _, out = e.fapiPost("/token", e.fapiAuth("bank", url.Values{"grant_type": {"client_credentials"}, "scope": {"api://ledger/.default"}}), e.proof(dpopEC(), "POST", "/token"), nil)
	wantOAuthError(t, "RS256 API, client credentials", st, out, 400, "invalid_scope")
	// An API that signs with ES256 is fine.
	if st, out := e.fapiPush("bank", fapiPushForm("scope", "openid api://vault/read")); st != 201 {
		t.Errorf("ES256 API: %d %v", st, out)
	}
}

// ---- refresh tokens ----

// Spec: oauth-clients / Same refresh token keeps working
// Spec: oauth-clients / Refresh without binding refused
func TestFAPIRefreshNotRotated(t *testing.T) {
	t.Parallel()
	e := newFAPIEnv(t, nil)
	k := dpopEC()
	st, _, out := e.fapiPost("/token", e.fapiRedeem("bank", e.fapiCode("bank")), e.proof(k, "POST", "/token"), nil)
	rt, _ := out["refresh_token"].(string)
	if st != 200 || rt == "" {
		t.Fatalf("redeem: %d %v", st, out)
	}
	refresh := func() url.Values {
		return e.fapiAuth("bank", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	}
	st, _, out = e.fapiPost("/token", refresh(), "", nil)
	wantOAuthError(t, "refresh without a proof", st, out, 400, "invalid_request")
	for i := range 2 {
		st, _, out = e.fapiPost("/token", refresh(), e.proof(k, "POST", "/token"), nil)
		if st != 200 || out["token_type"] != "DPoP" || e.accessCnf(out)["jkt"] != k.thumb() {
			t.Fatalf("refresh %d: %d %v", i+1, st, out)
		}
		if _, ok := out["refresh_token"]; ok {
			t.Errorf("refresh %d returned a new refresh token", i+1)
		}
	}
}

// ---- Message Signing ----

// newFAPIMSEnv is newFAPIEnv with "bank" a Message Signing client.
func newFAPIMSEnv(t *testing.T) *env {
	t.Helper()
	return newFAPIEnv(t, func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "bank" {
				c.Clients[i].FAPI = config.FAPI2MessageSigning
			}
		}
	})
}

// fapiObject is a PS256 request object for bank holding a valid pushed
// request with response_mode=jwt, aud the issuer, nbf now and exp ten
// minutes later; kv changes its claims (a nil value removes one).
func (e *env) fapiObject(kv ...any) string {
	now := time.Now()
	c := map[string]any{"iss": "bank", "client_id": "bank", "aud": e.ts.URL, "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"response_mode": "jwt"}
	for k, v := range fapiPushForm() {
		c[k] = v[0]
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(c, kv[i].(string))
		} else {
			c[kv[i].(string)] = kv[i+1]
		}
	}
	return fapiKey.signJWT("PS256", map[string]any{"typ": "oauth-authz-req+jwt"}, c)
}

// Spec: oauth-clients / Signed request and signed response
func TestFAPIMessageSigningFlow(t *testing.T) {
	t.Parallel()
	e := newFAPIMSEnv(t)
	st, out := e.fapiPush("bank", url.Values{"request": {e.fapiObject()}})
	if st != 201 {
		t.Fatalf("push: %d %v", st, out)
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"bank"}, "request_uri": {out["request_uri"].(string)}}.Encode()))
	_, claims := e.jarmJWT(queryResponse(t, res), "PS256")
	if claims["code"] == nil || claims["state"] != "f1" || claims["iss"] != e.srv.oidcIssuer || claims["aud"] != "bank" {
		t.Errorf("response claims %v", claims)
	}
}

// Spec: oauth-clients / Unsigned pushed request refused
// Spec: oauth-clients / Request object time and audience rules
func TestFAPIMessageSigningRequestObjects(t *testing.T) {
	t.Parallel()
	e := newFAPIMSEnv(t)
	st, out := e.fapiPush("bank", fapiPushForm("response_mode", "jwt"))
	wantOAuthError(t, "plain parameters", st, out, 400, "invalid_request_object")
	now := time.Now()
	for name, c := range map[string]struct {
		object string
		claim  string
	}{
		"no aud":       {e.fapiObject("aud", nil), "aud"},
		"no nbf":       {e.fapiObject("nbf", nil), "nbf"},
		"no exp":       {e.fapiObject("exp", nil), "exp"},
		"old nbf":      {e.fapiObject("nbf", now.Add(-61*time.Minute).Unix(), "exp", now.Add(-time.Minute+10*time.Minute).Unix()), "nbf"},
		"exp too late": {e.fapiObject("exp", now.Add(61*time.Minute).Unix()), "exp"},
		"RS256":        {fapiKey.signJWT("RS256", map[string]any{"typ": "oauth-authz-req+jwt"}, map[string]any{"iss": "bank", "aud": e.ts.URL}), "PS256, ES256 or EdDSA"},
		"another aud":  {e.fapiObject("aud", "https://other.test"), "aud"},
	} {
		st, out := e.fapiPush("bank", url.Values{"request": {c.object}})
		wantOAuthError(t, name, st, out, 400, "invalid_request_object")
		if d, _ := out["error_description"].(string); !strings.Contains(d, c.claim) {
			t.Errorf("%s: description %q does not mention %q", name, d, c.claim)
		}
	}
	// aud may be an array holding the issuer.
	if st, out := e.fapiPush("bank", url.Values{"request": {e.fapiObject("aud", []string{e.ts.URL, "https://other.test"})}}); st != 201 {
		t.Errorf("aud array with the issuer: %d %v", st, out)
	}
}

// Spec: oauth-clients / Response mode without JARM refused
func TestFAPIMessageSigningNeedsJARM(t *testing.T) {
	t.Parallel()
	e := newFAPIMSEnv(t)
	for _, mode := range []string{"query", ""} {
		st, out := e.fapiPush("bank", url.Values{"request": {e.fapiObject("response_mode", mode)}})
		wantOAuthError(t, "response_mode "+mode, st, out, 400, "invalid_request")
		if d, _ := out["error_description"].(string); !strings.Contains(d, "JARM") {
			t.Errorf("%q: description %q", mode, d)
		}
	}
	for _, mode := range []string{"query.jwt", "form_post.jwt"} {
		if st, out := e.fapiPush("bank", url.Values{"request": {e.fapiObject("response_mode", mode)}}); st != 201 {
			t.Errorf("%s: %d %v", mode, st, out)
		}
	}
}

// ---- provider paths ----

// Spec: oauth-clients / FAPI client at a provider path
// Spec: oauth-clients / FAPI client at IdPify's own paths under a profile
func TestFAPIProviderPaths(t *testing.T) {
	t.Parallel()
	e := newEnvServing(t, true, `"tls": {"self_signed": true}, "signing": {"algorithms": ["RS256", "PS256", "ES256", "EdDSA"]},`+keycloakBlock,
		func(c *config.Config) { c.Clients = append(c.Clients, fapiClient("bank", config.FAPI2)) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	realm := "/realms/" + keycloakRealm + "/protocol/openid-connect/"
	auth := func(form url.Values) url.Values {
		return withAssertion(with(form, "client_id", "bank"), fapiKey.signJWT("PS256", nil, e.assertionClaims("bank", "aud", e.srv.oidcIssuer)))
	}
	st, _, out := e.fapiPost(realm+"ext/par/request", auth(fapiPushForm()), "", nil)
	wantOAuthError(t, "realm PAR endpoint", st, out, 400, "unauthorized_client")
	st, _, out = e.fapiPost(realm+"token", auth(url.Values{"grant_type": {"client_credentials"}}), e.proof(dpopEC(), "POST", realm+"token"), nil)
	wantOAuthError(t, "realm token endpoint", st, out, 400, "unauthorized_client")

	// IdPify's own paths keep working.
	st, _, out = e.fapiPost("/par", auth(fapiPushForm()), "", nil)
	if st != 201 {
		t.Fatalf("own /par: %d %v", st, out)
	}
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"bank"}, "request_uri": {out["request_uri"].(string)}}.Encode()))
	cb := callbackParams(t, res)
	verifier, _ := pkce()
	st, _, out = e.fapiPost("/token", auth(url.Values{"grant_type": {"authorization_code"}, "code": {cb.Get("code")}, "redirect_uri": {fapiRedirect},
		"code_verifier": {verifier}}), e.proof(dpopEC(), "POST", "/token"), nil)
	if st != 200 || out["token_type"] != "DPoP" {
		t.Errorf("own /token: %d %v", st, out)
	}
}

// ---- issuer faults ----

// withWebFault gives client web the fault f.
func withWebFault(f string) func(*config.Config) {
	return func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].Fault = f
			}
		}
	}
}

// redeemsGood redeems code for client web and checks the ID token's issuer.
func (e *env) redeemsGood(code string) {
	e.t.Helper()
	res, body := e.redeem("/token", code)
	var out map[string]any
	_ = json.Unmarshal([]byte(body), &out)
	tok, _ := out["id_token"].(string)
	if res.StatusCode != 200 || tok == "" || e.idClaims(tok)["iss"] != e.ts.URL {
		e.t.Fatalf("redeem: %d %s", res.StatusCode, body)
	}
}

// Spec: fault-injection / Missing issuer
// Spec: fault-injection / Form post carries the fault
func TestAuthzNoIss(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withWebFault("authz_no_iss"))
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "state", "s1").Encode()))
	cb := callbackParams(t, res)
	if cb.Get("code") == "" || cb.Has("iss") || cb.Get("state") != "s1" {
		t.Fatalf("callback %v", cb)
	}
	e.redeemsGood(cb.Get("code"))
	res, body := b.get("/authorize?" + with(webQuery, "state", "s2", "response_mode", "form_post").Encode())
	if res.StatusCode != 200 || !strings.Contains(body, `name="code"`) || !strings.Contains(body, `name="state" value="s2"`) || strings.Contains(body, `name="iss"`) {
		t.Fatalf("form_post: %d %s", res.StatusCode, body)
	}
}

// Spec: fault-injection / Wrong issuer
// Spec: fault-injection / JARM responses unchanged
func TestAuthzWrongIss(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, func(c *config.Config) { withAPIs(c); withWebFault("authz_wrong_iss")(c) })
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + webQuery.Encode()))
	cb := callbackParams(t, res)
	if cb.Get("code") == "" || !cb.Has("iss") || cb.Get("iss") == e.ts.URL {
		t.Fatalf("callback %v", cb)
	}
	e.redeemsGood(cb.Get("code"))
	res, _ = b.follow(b.get("/authorize?" + with(webQuery, "scope", "api://api-b/delete").Encode()))
	cb = callbackParams(t, res)
	if cb.Get("error") != "invalid_scope" || !cb.Has("iss") || cb.Get("iss") == e.ts.URL {
		t.Fatalf("error callback %v", cb)
	}
	res, _ = b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "jwt").Encode()))
	if _, claims := e.jarmJWT(queryResponse(t, res), "RS256"); claims["iss"] != e.ts.URL || claims["code"] == nil {
		t.Fatalf("JARM claims %v", claims)
	}
}
