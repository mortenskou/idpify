package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// JWT Secured Authorization Response Mode (openspec change jarm).

// jarmJWT decodes a response JWT and checks that it verifies under alg with
// the published key its kid names (rebuilt from the JWKS, not with our own
// verifier). It returns the header and the claims.
func (e *env) jarmJWT(tok, alg string) (map[string]any, map[string]any) {
	e.t.Helper()
	h, claims := jwtHeaderClaims(e.t, tok)
	if h["alg"] != alg {
		e.t.Fatalf("response JWT alg %v, want %s", h["alg"], alg)
	}
	for _, k := range e.jwksKeys() {
		if k["kid"] == h["kid"] && k["alg"] == alg {
			if !verifyJWS(tok, alg, jwkPublic(e.t, k)) {
				e.t.Fatalf("response JWT does not verify with published key %v", h["kid"])
			}
			return h, claims
		}
	}
	e.t.Fatalf("response JWT kid %v is not a published %s key", h["kid"], alg)
	return nil, nil
}

// jwtHeaderClaims decodes a JWT's header and claims without verifying it.
func jwtHeaderClaims(t *testing.T, tok string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", tok)
	}
	var h, claims map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(hb, &h) != nil || json.Unmarshal(cb, &claims) != nil {
		t.Fatalf("JWT header %s, claims %s", hb, cb)
	}
	return h, claims
}

// onlyResponse checks that vals holds exactly one parameter, response, and
// returns it.
func onlyResponse(t *testing.T, where string, vals url.Values) string {
	t.Helper()
	if len(vals) != 1 || vals.Get("response") == "" {
		t.Fatalf("%s holds %v, want only response", where, vals)
	}
	return vals.Get("response")
}

// queryResponse checks that res is a 303 to the client with only response
// in its query and no fragment, and returns the response JWT.
func queryResponse(t *testing.T, res *http.Response) string {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect to client, got %d", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Fragment != "" {
		t.Fatalf("fragment in %s", u)
	}
	return onlyResponse(t, "query", u.Query())
}

func TestJARMCodeInQuery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt", "state", "s1").Encode()))
	tok := queryResponse(t, res)
	h, claims := e.jarmJWT(tok, "RS256")
	// Spec: oidc / Code in a signed response
	if h["kid"] == nil || claims["iss"] != e.ts.URL || claims["aud"] != "web" || claims["state"] != "s1" || claims["code"] == nil {
		t.Fatalf("response JWT header %v claims %v", h, claims)
	}
	exp, _ := claims["exp"].(float64)
	if d := time.Unix(int64(exp), 0).Sub(e.srv.now()); d < 9*time.Minute || d > 11*time.Minute {
		t.Fatalf("exp %v is %v from now, want ten minutes", exp, d)
	}
	st, tokens := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {claims["code"].(string)}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 || tokens["id_token"] == nil {
		t.Fatalf("code from the response JWT not redeemable: %d %v", st, tokens)
	}
}

// fragmentResponse checks that res is a 303 to the client with no query
// and only response in its fragment, and returns the response JWT.
func fragmentResponse(t *testing.T, res *http.Response) string {
	t.Helper()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect to client, got %d", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if u.RawQuery != "" {
		t.Fatalf("query in %s", u)
	}
	f, err := url.ParseQuery(u.EscapedFragment())
	if err != nil {
		t.Fatal(err)
	}
	return onlyResponse(t, "fragment", f)
}

func TestJARMDefaultModePerResponseType(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	b, _ := e.signIn("alice", "alice-pass")
	_, challenge := pkce()
	q := with(implicitQuery, "code_challenge", challenge, "code_challenge_method", "S256")
	// Spec: oidc / Default JARM mode per response type
	res, _ := b.follow(b.get("/authorize?" + with(q, "response_type", "code", "response_mode", "jwt").Encode()))
	_, claims := e.jarmJWT(queryResponse(t, res), "RS256")
	if claims["code"] == nil || claims["aud"] != "spa" {
		t.Fatalf("code response claims %v", claims)
	}
	res, _ = b.follow(b.get("/authorize?" + with(q, "response_type", "code id_token token", "response_mode", "jwt").Encode()))
	_, claims = e.jarmJWT(fragmentResponse(t, res), "RS256")
	for _, k := range []string{"code", "access_token", "token_type", "expires_in", "id_token", "state"} {
		if claims[k] == nil {
			t.Fatalf("hybrid response claims lack %s: %v", k, claims)
		}
	}
	// fragment.jwt asked for by name, for a code.
	res, _ = b.follow(b.get("/authorize?" + with(q, "response_type", "code", "response_mode", "fragment.jwt").Encode()))
	if _, claims = e.jarmJWT(fragmentResponse(t, res), "RS256"); claims["code"] == nil {
		t.Fatalf("fragment.jwt claims %v", claims)
	}
}

func TestJARMFormPost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	res, body := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "form_post.jwt", "state", "s1").Encode()))
	// Spec: oidc / Posted signed response
	if res.StatusCode != 200 || !strings.Contains(body, `action="http://app.test/cb"`) {
		t.Fatalf("form_post.jwt page: %d\n%s", res.StatusCode, body)
	}
	fields := url.Values{}
	for _, m := range regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields.Add(m[1], htmlUnescape(m[2]))
	}
	_, claims := e.jarmJWT(onlyResponse(t, "posted fields", fields), "RS256")
	if claims["code"] == nil || claims["state"] != "s1" {
		t.Fatalf("posted response claims %v", claims)
	}
}

func TestJARMTampered(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt").Encode()))
	tok := queryResponse(t, res)
	h, claims := e.jarmJWT(tok, "RS256")
	var key map[string]any
	for _, k := range e.jwksKeys() {
		if k["kid"] == h["kid"] {
			key = k
		}
	}
	parts := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sig[len(sig)/2] ^= 1
	flipped := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	claims["code"] = "another-code"
	payload, _ := json.Marshal(claims)
	changed := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + parts[2]
	// Spec: oidc / Tampered signed response
	for name, bad := range map[string]string{"signature bit": flipped, "code": changed} {
		if verifyJWS(bad, "RS256", jwkPublic(t, key)) {
			t.Fatalf("response JWT with a changed %s still verifies", name)
		}
	}
}

func TestJARMErrors(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, implicitSPA(true, true))
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Error in a signed response
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt", "state", "s1", "response_type", "bogus").Encode()))
	_, claims := e.jarmJWT(queryResponse(t, res), "RS256")
	if claims["error"] != "unsupported_response_type" || claims["state"] != "s1" || claims["aud"] != "web" || claims["iss"] != e.ts.URL || claims["code"] != nil {
		t.Fatalf("error response claims %v", claims)
	}
	anon := e.browser()
	res, _ = anon.follow(anon.get("/authorize?" + with(webQuery, "response_mode", "query.jwt", "state", "s1", "prompt", "none").Encode()))
	if _, claims = e.jarmJWT(queryResponse(t, res), "RS256"); claims["error"] != "login_required" || claims["state"] != "s1" {
		t.Fatalf("prompt=none response claims %v", claims)
	}

	// Spec: oidc / Tokens refused in the query
	res, _ = b.follow(b.get("/authorize?" + with(implicitQuery, "response_type", "id_token token", "response_mode", "query.jwt").Encode()))
	if _, claims = e.jarmJWT(fragmentResponse(t, res), "RS256"); claims["error"] != "invalid_request" || claims["id_token"] != nil || claims["access_token"] != nil {
		t.Fatalf("query.jwt with tokens: claims %v", claims)
	}

	// Spec: oidc / Unknown or bad client stays a page
	for name, q := range map[string]url.Values{
		"unknown client":        with(webQuery, "client_id", "nobody", "response_mode", "query.jwt"),
		"unregistered redirect": with(webQuery, "redirect_uri", "http://evil.test/cb", "response_mode", "query.jwt"),
	} {
		res, body := b.get("/authorize?" + q.Encode())
		if res.StatusCode != 400 || res.Header.Get("Location") != "" {
			t.Fatalf("%s: %d %q\n%s", name, res.StatusCode, res.Header.Get("Location"), body)
		}
	}
}

func TestJARMAlgorithmChosen(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), func(c *config.Config) {
		for i := range c.Clients {
			if c.Clients[i].ClientID == "web" {
				c.Clients[i].AuthorizationAlg = "ES256"
			}
		}
	}))
	b, _ := e.signIn("alice", "alice-pass")
	res, _ := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt").Encode()))
	// Spec: oidc / Algorithm chosen
	if _, claims := e.jarmJWT(queryResponse(t, res), "ES256"); claims["code"] == nil {
		t.Fatalf("ES256 response claims %v", claims)
	}
}

// Spec: oidc / Algorithm refused
// (the admin form and registration; the configuration's half is in
// internal/config)
func TestJARMAlgorithmRefused(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withRegistration)
	a, csrf := e.signIn("admin", "admin-pass")
	res, body := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "authorization_signed_response_alg": {"ES256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 400 || !strings.Contains(body, "ES256") || c.AuthorizationAlg != "" {
		t.Fatalf("admin form: %d %+v\n%s", res.StatusCode, c, body)
	}
	n := len(e.srv.store.Clients())
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"authorization_signed_response_alg":"ES256"}`)
	if st != 400 || out["error"] != "invalid_client_metadata" || !containsStr(out["error_description"], "RS256") || len(e.srv.store.Clients()) != n {
		t.Fatalf("registration: %d %v", st, out)
	}
}

func TestJARMRegistrationReturnsAlgorithm(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withRegistration, withAlgs("PS256")))
	// Spec: oidc / Registration returns the algorithm
	st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"],"authorization_signed_response_alg":"PS256"}`)
	if st != 201 || out["authorization_signed_response_alg"] != "PS256" {
		t.Fatalf("PS256: %d %v", st, out)
	}
	if c, _ := e.srv.store.Client(out["client_id"].(string)); c.AuthorizationAlg != "PS256" {
		t.Fatalf("stored %+v", c)
	}
	if st, out := e.regCall("POST", "/register", "", `{"redirect_uris":["http://app.test/cb"]}`); st != 201 || out["authorization_signed_response_alg"] != "RS256" {
		t.Fatalf("default: %d %v", st, out)
	}
}

func TestJARMAlgorithmFormAndTestAPI(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, chain(withAlgs("ES256"), withAPI))
	a, csrf := e.signIn("admin", "admin-pass")
	_, page := a.get("/admin/clients/web")
	if !strings.Contains(page, `name="authorization_signed_response_alg"`) {
		t.Fatal("the client form has no authorization response algorithm")
	}
	res, _ := a.post("/admin/clients/web", url.Values{"csrf": {csrf}, "redirect_uris": {"http://app.test/cb"}, "authorization_signed_response_alg": {"ES256"}})
	if c, _ := e.srv.store.Client("web"); res.StatusCode != 303 || c.AuthorizationAlg != "ES256" {
		t.Fatalf("admin form save: %d %+v", res.StatusCode, c)
	}
	st, out := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"authorization_signed_response_alg":"RS256"}`)
	if c, _ := e.srv.store.Client("web"); st != 204 || c.AuthorizationAlg != "" {
		t.Fatalf("test API: %d %v %+v", st, out, c)
	}
}

func TestJARMProviderPaths(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withTenant)
	b, _ := e.signIn("alice", "alice-pass")
	// Spec: oidc / Entra tenant path
	res, _ := b.follow(b.get(tenantAuthorize + "?" + with(webQuery, "response_mode", "query.jwt").Encode()))
	cb := callbackParams(t, res)
	if cb.Get("error") != "invalid_request" || cb.Has("response") || cb.Has("code") {
		t.Fatalf("JARM at the tenant path: %s", res.Header.Get("Location"))
	}
	d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
	if modes := fmt.Sprint(d["response_modes_supported"]); strings.Contains(modes, "jwt") {
		t.Errorf("tenant discovery lists %s", modes)
	}
	if _, ok := d["authorization_signing_alg_values_supported"]; ok {
		t.Error("tenant discovery lists authorization_signing_alg_values_supported")
	}
	// Spec: oidc / Root path under a profile
	res, _ = b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt").Encode()))
	if _, claims := e.jarmJWT(queryResponse(t, res), "RS256"); claims["code"] == nil {
		t.Fatalf("JARM at the root path under Entra: %v", claims)
	}
	if modes := fmt.Sprint(e.discovery("/.well-known/openid-configuration")["response_modes_supported"]); !strings.Contains(modes, "query.jwt") {
		t.Errorf("root discovery under Entra lists %s", modes)
	}
}

func TestJARMDiscoveryAlgorithms(t *testing.T) {
	t.Parallel()
	e := newEnvCfg(t, withAlgs("ES256", "HS256"))
	// Spec: oidc / Supported features
	// (with more algorithms: HS256 is not one for responses)
	if got := fmt.Sprint(e.discovery("/.well-known/openid-configuration")["authorization_signing_alg_values_supported"]); got != "[RS256 ES256]" {
		t.Errorf("authorization_signing_alg_values_supported = %s", got)
	}
}

func TestJARMFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b, _ := e.signIn("alice", "alice-pass")
	redeem := func(fault string, code any) {
		t.Helper()
		s, _ := code.(string)
		st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {s}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
		if st != 200 || tok["id_token"] == nil {
			t.Fatalf("%s: code not redeemable: %d %v", fault, st, tok)
		}
		e.jwksClaims(tok["id_token"].(string))
	}
	// Spec: fault-injection / Broken signed responses
	for _, fault := range []string{"jarm_expired", "jarm_wrong_audience", "jarm_wrong_issuer", "jarm_bad_signature", "jarm_alg_none"} {
		e.setClientFault("web", fault)
		res, _ := b.follow(b.get("/authorize?" + with(webQuery, "response_mode", "query.jwt").Encode()))
		tok := queryResponse(t, res)
		h, claims := jwtHeaderClaims(t, tok)
		switch fault {
		case "jarm_alg_none":
			if h["alg"] != "none" || !strings.HasSuffix(tok, ".") {
				t.Fatalf("%s: header %v, token %s", fault, h, tok)
			}
		case "jarm_bad_signature":
			var key map[string]any
			for _, k := range e.jwksKeys() {
				if k["kid"] == h["kid"] {
					key = k
				}
			}
			if key == nil || verifyJWS(tok, "RS256", jwkPublic(t, key)) {
				t.Fatalf("%s: the response JWT verifies (kid %v)", fault, h["kid"])
			}
		default:
			e.jarmJWT(tok, "RS256")
			exp, _ := claims["exp"].(float64)
			bad := map[string]bool{
				"jarm_expired":        int64(exp) < e.srv.now().Unix(),
				"jarm_wrong_audience": claims["aud"] != "web",
				"jarm_wrong_issuer":   claims["iss"] != e.ts.URL,
			}
			if !bad[fault] {
				t.Fatalf("%s: claims %v", fault, claims)
			}
			for f, broken := range bad {
				if f != fault && broken {
					t.Fatalf("%s also broke %s: %v", fault, f, claims)
				}
			}
		}
		redeem(fault, claims["code"])
	}
	// Spec: fault-injection / Other response modes unchanged
	e.setClientFault("web", "jarm_bad_signature")
	_, tok := e.webTokens(webQuery)
	e.jwksClaims(tok["id_token"].(string))
}
