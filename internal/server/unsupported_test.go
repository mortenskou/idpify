package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
)

// A profile's provider surface follows its provider (openspec change
// profile-unsupported-grants).

// tenantToken is the Entra tenant token endpoint.
const tenantToken = "/" + tenant + "/oauth2/v2.0/token"

func TestProviderSurface(t *testing.T) {
	t.Parallel()

	t.Run("root paths", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Root paths keep every feature
		e := exchangeEnv(t, func(c *config.Config) { withTenant(c); withCIBA(c) })
		tok := e.subjectToken()
		st, out := e.tokenAt(tenantToken, rfc8693(tok), "api-a", "api-a-secret")
		wantOAuthError(t, "RFC 8693 at the tenant token endpoint", st, out, 400, "unsupported_grant_type")
		if st, out := e.tokenAt("/token", rfc8693(tok), "api-a", "api-a-secret"); st != 200 || out["access_token"] == nil {
			t.Fatalf("RFC 8693 at /token: %d %v", st, out)
		}
		e.apiTestToken("web", "alice", "openid")
	})

	t.Run("DPoP", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / DPoP ignored where the provider lacks it
		e := newEnvCfg(t, withTenant)
		k := dpopEC()
		st, _, out := e.dpopToken(tenantToken, webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", tenantToken))
		if st != 200 || out["token_type"] != "Bearer" {
			t.Fatalf("tenant token endpoint with a proof: %d %v", st, out)
		}
		if _, has := e.cnfJKT(out["access_token"].(string)); has {
			t.Fatal("tenant access token has cnf")
		}
		st, _, out = e.dpopToken("/token", webCodeForm(e.webCode(webQuery)), "web", "web-secret", e.proof(k, "POST", "/token"))
		if st != 200 || out["token_type"] != "DPoP" {
			t.Fatalf("/token with a proof: %d %v", st, out)
		}
		if jkt, _ := e.cnfJKT(out["access_token"].(string)); jkt != k.thumb() {
			t.Fatalf("cnf.jkt %q", jkt)
		}
	})

	t.Run("test API", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Test API under a provider without the grant
		e := newGoogle(t, googleWith(""), nil)
		if tok := e.testToken("web", "alice", "openid"); tok["access_token"] == nil || tok["id_token"] == nil {
			t.Fatalf("test token: %v", tok)
		}
		st, out := e.tokenAt("/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
		wantOAuthError(t, "client credentials at Google's /token", st, out, 400, "unsupported_grant_type")
	})
}

// wantEntraUnsupported checks Entra's refusal of a grant it lacks.
func wantEntraUnsupported(t *testing.T, what string, st int, out map[string]any) {
	t.Helper()
	wantOAuthError(t, what, st, out, 400, "unsupported_grant_type")
	if mustJSON(out["error_codes"]) != "[70003]" {
		t.Errorf("%s: error_codes %v", what, out["error_codes"])
	}
	desc, _ := out["error_description"].(string)
	if !strings.HasPrefix(desc, "AADSTS70003: ") {
		t.Errorf("%s: error_description %q", what, desc)
	}
	for _, m := range []string{"trace_id", "correlation_id"} {
		if v, _ := out[m].(string); !isGUID(v) {
			t.Errorf("%s: %s %v", what, m, out[m])
		}
	}
	if ts, _ := out["timestamp"].(string); ts == "" {
		t.Errorf("%s: no timestamp", what)
	} else if _, err := time.Parse("2006-01-02 15:04:05Z", ts); err != nil {
		t.Errorf("%s: timestamp %q: %v", what, ts, err)
	}
}

// discoveryHas lists the members of doc that are there.
func discoveryHas(doc map[string]any, members ...string) []string {
	var has []string
	for _, m := range members {
		if _, ok := doc[m]; ok {
			has = append(has, m)
		}
	}
	return has
}

func TestEntraUnsupportedGrants(t *testing.T) {
	t.Parallel()

	t.Run("lacks", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grant Entra lacks at the tenant endpoint
		e := exchangeEnv(t, func(c *config.Config) { withTenant(c); withCIBA(c) })
		id := e.cibaStart("openid")
		e.cibaApproveDirect(id)
		st, out := e.tokenAt(tenantToken, url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {id}}, "bank", "bank-secret")
		wantEntraUnsupported(t, "CIBA", st, out)
		st, out = e.tokenAt(tenantToken, rfc8693(e.subjectToken()), "api-a", "api-a-secret")
		wantEntraUnsupported(t, "RFC 8693", st, out)
		if st, out := e.cibaPoll(id); st != 200 || out["access_token"] == nil {
			t.Fatalf("CIBA at /token after the refusal: %d %v", st, out)
		}
	})

	t.Run("has", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grants Entra has stay
		e := exchangeEnv(t, func(c *config.Config) { withTenant(c); withDevice(c); c.TestMode.PasswordGrant = true })
		_, tok := e.codeFlow("/"+tenant+"/oauth2/v2.0/authorize", tenantToken, "openid offline_access")
		rt, _ := tok["refresh_token"].(string)
		if rt == "" {
			t.Fatalf("no refresh token: %v", tok)
		}
		ok := func(what string, st int, out map[string]any) {
			t.Helper()
			if st != 200 || out["access_token"] == nil {
				t.Errorf("%s at the tenant token endpoint: %d %v", what, st, out)
			}
		}
		st, out := e.tokenAt(tenantToken, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret")
		ok("refresh", st, out)
		st, out = e.tokenAt(tenantToken, url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret")
		ok("client credentials", st, out)
		dc := e.deviceCode("openid")["device_code"].(string)
		e.approveDirect(dc)
		st, out = e.tokenAt(tenantToken, url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {dc}}, "", "")
		ok("device code", st, out)
		st, out = e.tokenAt(tenantToken, url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"},
			"scope": {"openid"}}, "web", "web-secret")
		ok("password", st, out)
		st, out = e.tokenAt(tenantToken, obo(e.subjectToken()), "api-a", "api-a-secret")
		ok("on-behalf-of", st, out)
	})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Tenant discovery leaves out what Entra lacks
		e := newEnvCfg(t, func(c *config.Config) { withTenant(c); withRegistration(c); withCIBA(c); c.DeviceFlow.Enabled = true })
		d := e.discovery("/" + tenant + "/v2.0/.well-known/openid-configuration")
		if _, ok := d["device_authorization_endpoint"]; !ok {
			t.Error("no device_authorization_endpoint")
		}
		if has := discoveryHas(d, "grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint",
			"pushed_authorization_request_endpoint", "backchannel_authentication_endpoint", "dpop_signing_alg_values_supported"); has != nil {
			t.Errorf("tenant discovery has %v", has)
		}
	})
}

// rawTokenAt posts a token request to path with HTTP Basic client
// authentication (none without user) and returns the status and body.
func (e *env) rawTokenAt(path string, form url.Values, user, pass string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

func TestCognitoUnsupportedGrants(t *testing.T) {
	t.Parallel()

	t.Run("lacks", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grants Cognito lacks
		e := newCognito(t, func(c *config.Config) {
			withCognitoApps()(c)
			withCIBA(c) // with the public client cli
			c.DeviceFlow.Enabled, c.TestMode.PasswordGrant = true, true
		})
		dc := e.deviceCode("openid")["device_code"].(string)
		e.approveDirect(dc)
		id := e.cibaStart("openid")
		e.cibaApproveDirect(id)
		subject := e.cognitoFlow("alice", "alice-pass", "orders/read")["access_token"].(string)
		type req struct {
			form       url.Values
			user, pass string
		}
		for what, r := range map[string]req{
			"password":     {url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret"},
			"device code":  {url.Values{"grant_type": {deviceGrantType}, "client_id": {"cli"}, "device_code": {dc}}, "", ""},
			"CIBA":         {url.Values{"grant_type": {cibaGrantType}, "auth_req_id": {id}}, "bank", "bank-secret"},
			"RFC 8693":     {url.Values{"grant_type": {tokenExchangeGrant}, "subject_token": {subject}, "subject_token_type": {accessTokenType}, "scope": {"stock/read"}}, "orders", "orders-secret"},
			"on-behalf-of": {url.Values{"grant_type": {jwtBearerGrantType}, "requested_token_use": {"on_behalf_of"}, "assertion": {subject}, "scope": {"stock/read"}}, "orders", "orders-secret"},
		} {
			if st, body := e.rawTokenAt("/oauth2/token", r.form, r.user, r.pass); st != 400 || strings.TrimSpace(body) != `{"error":"unsupported_grant_type"}` {
				t.Errorf("%s at /oauth2/token: %d %s", what, st, body)
			}
		}
		if st, out := e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"},
			"scope": {"openid"}}, "web", "web-secret"); st != 200 {
			t.Errorf("password grant at /token: %d %v", st, out)
		}
		// The refusals used nothing up.
		if st, out := e.cibaPoll(id); st != 200 {
			t.Errorf("CIBA at /token after the refusal: %d %v", st, out)
		}
	})

	t.Run("has", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grants Cognito has
		e := newCognito(t, withCognitoApps())
		rt := e.cognitoFlow("alice", "alice-pass", "openid")["refresh_token"].(string)
		if st, out := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 {
			t.Errorf("refresh: %d %v", st, out)
		}
		if st, out := e.tokenAt("/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"orders/read"}}, "worker", "worker-secret"); st != 200 {
			t.Errorf("client credentials: %d %v", st, out)
		}
	})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Pool discovery leaves out what Cognito lacks
		e := newCognito(t, func(c *config.Config) { withRegistration(c); withCIBA(c); c.DeviceFlow.Enabled = true })
		d := e.discovery("/" + pool + "/.well-known/openid-configuration")
		if g := mustJSON(d["grant_types_supported"]); g != `["authorization_code","refresh_token","client_credentials"]` {
			t.Errorf("grant_types_supported %s", g)
		}
		if has := discoveryHas(d, "introspection_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint",
			"device_authorization_endpoint", "backchannel_authentication_endpoint", "dpop_signing_alg_values_supported"); has != nil {
			t.Errorf("pool discovery has %v", has)
		}
	})
}

func TestGoogleUnsupportedGrants(t *testing.T) {
	t.Parallel()

	t.Run("lacks", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grants Google lacks
		e := newGoogle(t, googleWith(""), func(c *config.Config) {
			c.TestMode.PasswordGrant = true
			c.Clients = append(c.Clients, config.ClientSeed{ClientID: "worker", ClientSecret: "worker-secret", RedirectURIs: []string{"http://worker.test/cb"}})
		})
		for what, form := range map[string]url.Values{
			"client credentials": {"grant_type": {"client_credentials"}},
			"password":           {"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}},
		} {
			st, out := e.tokenAt("/token", form, "worker", "worker-secret")
			wantOAuthError(t, what, st, out, 400, "unsupported_grant_type")
			if out["access_token"] != nil || out["id_token"] != nil {
				t.Errorf("%s: tokens issued", what)
			}
		}
	})

	t.Run("has", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Grants Google has
		e := newGoogle(t, googleWith(""), withDevice)
		tok := e.googleFlow("alice", "alice-pass", googleQuery("openid", "access_type", "offline"))
		rt, _ := tok["refresh_token"].(string)
		if st, out := e.tokenAt("/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}}, "web", "web-secret"); st != 200 {
			t.Errorf("refresh: %d %v", st, out)
		}
		dc := e.deviceCode("openid")["device_code"].(string)
		e.approveDirect(dc)
		if st, out := e.poll(dc); st != 200 || out["access_token"] == nil {
			t.Errorf("device code: %d %v", st, out)
		}
	})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Google discovery leaves out what Google lacks
		e := newGoogle(t, googleWith(""), func(c *config.Config) { withRegistration(c); withCIBA(c); c.DeviceFlow.Enabled = true })
		d := e.discovery("/.well-known/openid-configuration")
		if g := mustJSON(d["grant_types_supported"]); g != `["authorization_code","refresh_token","`+deviceGrantType+`"]` {
			t.Errorf("grant_types_supported %s", g)
		}
		if has := discoveryHas(d, "introspection_endpoint", "registration_endpoint", "pushed_authorization_request_endpoint",
			"backchannel_authentication_endpoint", "dpop_signing_alg_values_supported"); has != nil {
			t.Errorf("Google discovery has %v", has)
		}
	})
}

// oktaSubject is an access token for alice addressed to api-a under the
// Okta profile (its scope names api-a's API).
func (e *env) oktaSubject() string {
	e.t.Helper()
	return e.apiTestToken("web", "alice", "openid api://api-a/read")["access_token"].(string)
}

func TestOktaExchangeRules(t *testing.T) {
	t.Parallel()
	const oktaToken = oktaDefault + "/v1/token"

	t.Run("on-behalf-of", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / On-behalf-of at the Okta path
		e := newOkta(t, oktaBlock, withAPIs)
		st, out := e.tokenAt(oktaToken, obo(e.oktaSubject()), "api-a", "api-a-secret")
		wantOAuthError(t, "on-behalf-of at the Okta path", st, out, 400, "invalid_grant")
		if st, out := e.tokenAt("/token", obo(e.oktaSubject()), "api-a", "api-a-secret"); st != 200 || out["access_token"] == nil {
			t.Fatalf("on-behalf-of at /token: %d %v", st, out)
		}
	})

	t.Run("scope", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Exchange scope Okta refuses
		e := newOkta(t, oktaBlock, withAPIs)
		for _, scope := range []string{"api://api-b/read offline_access", "openid api://api-b/read"} {
			st, out := e.tokenAt(oktaToken, rfc8693(e.oktaSubject(), "scope", scope), "api-a", "api-a-secret")
			wantOAuthError(t, "exchange with "+scope, st, out, 400, "invalid_scope")
		}
		st, out := e.tokenAt(oktaToken, rfc8693(e.oktaSubject()), "api-a", "api-a-secret")
		if st != 200 || out["access_token"] == nil {
			t.Fatalf("exchange for api://api-b/read: %d %v", st, out)
		}
		if at := e.idClaims(out["access_token"].(string)); at["aud"] != "api-b" {
			t.Fatalf("exchanged access token: %v", at)
		}
	})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Okta discovery grants
		e := newOkta(t, oktaBlock, withAPIs)
		g := mustJSON(e.discovery(oktaDefault + "/.well-known/openid-configuration")["grant_types_supported"])
		if !strings.Contains(g, `"`+tokenExchangeGrant+`"`) || strings.Contains(g, jwtBearerGrant) {
			t.Errorf("Okta discovery grant_types_supported %s", g)
		}
		// The org authorization server's discovery is the root document.
		o := newOkta(t, oktaWith(`"authorization_server": "org"`), withAPIs)
		if g := strings.Join(grantTypesOf(o), " "); !strings.Contains(g, tokenExchangeGrant) || strings.Contains(g, jwtBearerGrant) {
			t.Errorf("org discovery grant_types_supported %s", g)
		}
	})
}

// auth0Subject is an access token for alice addressed to api-a under the
// Auth0 profile (audience api-a, without openid, so aud is one value).
func (e *env) auth0Subject() string {
	e.t.Helper()
	st, raw := e.testAPI("/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "read", "audience": "api-a"}`)
	out := map[string]any{}
	json.Unmarshal([]byte(raw), &out)
	if st != 200 {
		e.t.Fatalf("test token: %d %s", st, raw)
	}
	return out["access_token"].(string)
}

func TestAuth0ExchangeRules(t *testing.T) {
	t.Parallel()

	t.Run("grants", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Exchange grants at the Auth0 path
		e := newAuth0(t, auth0Block, withAPIs)
		exchange := func(sub string) url.Values { return rfc8693(sub) }
		st, out := e.tokenAt("/oauth/token", exchange(e.auth0Subject()), "api-a", "api-a-secret")
		wantOAuthError(t, "RFC 8693 at /oauth/token", st, out, 400, "invalid_request")
		st, out = e.tokenAt("/oauth/token", obo(e.auth0Subject()), "api-a", "api-a-secret")
		wantOAuthError(t, "on-behalf-of at /oauth/token", st, out, 400, "invalid_request")
		if st, out := e.tokenAt("/token", exchange(e.auth0Subject()), "api-a", "api-a-secret"); st != 200 || out["access_token"] == nil {
			t.Fatalf("RFC 8693 at /token: %d %v", st, out)
		}
	})

	t.Run("discovery", func(t *testing.T) {
		t.Parallel()
		// Spec: emulation-profiles / Auth0 discovery leaves out what Auth0 lacks
		e := newAuth0(t, auth0Block, func(c *config.Config) { withAPIs(c); withRegistration(c); c.DeviceFlow.Enabled = true })
		d := e.discovery("/.well-known/openid-configuration")
		if has := discoveryHas(d, "device_authorization_endpoint", "pushed_authorization_request_endpoint"); len(has) != 2 {
			t.Errorf("Auth0 discovery has only %v of the device and PAR endpoints", has)
		}
		if g := mustJSON(d["grant_types_supported"]); strings.Contains(g, tokenExchangeGrant) || strings.Contains(g, jwtBearerGrant) {
			t.Errorf("Auth0 discovery grant_types_supported %s", g)
		}
		if has := discoveryHas(d, "introspection_endpoint", "registration_endpoint"); has != nil {
			t.Errorf("Auth0 discovery has %v", has)
		}
	})
}

// TestProfileGrantMatrix checks every profile against the provider matrix
// of the profile-unsupported-grants design: the grants its provider has
// (nil for no restriction), the discovery members it lacks, the grant
// types its discovery hides, whether it refuses IdPify's form of a grant
// it has (grantCheck) and whether it has DPoP. A new profile must state
// its provider's here.
func TestProfileGrantMatrix(t *testing.T) {
	t.Parallel()
	noPAR := []string{"pushed_authorization_request_endpoint", "require_pushed_authorization_requests"}
	type row struct {
		grants, noDiscovery, hidden []string
		check, dpop                 bool
	}
	matrix := map[string]row{
		config.ProfileNone: {dpop: true},
		config.ProfileEntra: {
			grants:      []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, jwtBearerGrantType},
			noDiscovery: append([]string{"grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint"}, noPAR...),
		},
		config.ProfileCognito: {
			grants:      []string{"authorization_code", "refresh_token", "client_credentials"},
			noDiscovery: append([]string{"introspection_endpoint", "registration_endpoint"}, noPAR...),
		},
		config.ProfileOkta:  {hidden: []string{jwtBearerGrantType}, check: true, dpop: true},
		config.ProfileAuth0: {noDiscovery: []string{"introspection_endpoint", "registration_endpoint"}, hidden: []string{tokenExchangeGrantType, jwtBearerGrantType}, check: true, dpop: true},
		config.ProfileGoogle: {
			grants:      []string{"authorization_code", "refresh_token", deviceGrantType},
			noDiscovery: append([]string{"introspection_endpoint", "registration_endpoint"}, noPAR...),
		},
		// No OAuth server of its own: IdPify's flows issue its tokens.
		config.ProfileFirebase: {dpop: true},
		// Apple: the code and refresh grants; its discovery document is
		// its own list of members (appleDiscovery), not a filtered copy.
		config.ProfileApple: {grants: []string{"authorization_code", "refresh_token"}},
		// B2C: the code, refresh and client credentials grants (ROPC only
		// through a ROPC user flow, not emulated).
		// AD FS: code, refresh, client credentials, password, device code
		// and on-behalf-of; no introspection, revocation, registration,
		// PAR or DPoP.
		// GitHub: code, refresh and device code; no DPoP.
		config.ProfileGitHub: {grants: []string{"authorization_code", "refresh_token", deviceGrantType}},
		config.ProfileADFS: {check: true, grants: []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, jwtBearerGrantType},
			noDiscovery: []string{"introspection_endpoint", "revocation_endpoint", "registration_endpoint",
				"pushed_authorization_request_endpoint", "require_pushed_authorization_requests"}},
		config.ProfileB2C: {grants: []string{"authorization_code", "refresh_token", "client_credentials"},
			noDiscovery: []string{"grant_types_supported", "introspection_endpoint", "revocation_endpoint", "registration_endpoint",
				"pushed_authorization_request_endpoint", "require_pushed_authorization_requests", "userinfo_endpoint"}},
		// Keycloak has every grant IdPify has but the on-behalf-of form.
		config.ProfileKeycloak: {
			grants: []string{"authorization_code", "refresh_token", "client_credentials", "password", deviceGrantType, cibaGrantType, tokenExchangeGrantType},
			dpop:   true,
		},
	}
	sorted := func(v []string) string { return mustJSON(slices.Sorted(slices.Values(v))) }
	for name, p := range profiles {
		want, ok := matrix[name]
		if !ok {
			t.Errorf("profile %s is not in the provider matrix: state its provider's grants, discovery and DPoP", name)
			continue
		}
		if (p.grants == nil) != (want.grants == nil) || sorted(p.grants) != sorted(want.grants) {
			t.Errorf("%s grants %v, want %v", name, p.grants, want.grants)
		}
		if sorted(p.noDiscovery) != sorted(want.noDiscovery) {
			t.Errorf("%s noDiscovery %v, want %v", name, p.noDiscovery, want.noDiscovery)
		}
		if sorted(p.hiddenGrants) != sorted(want.hidden) {
			t.Errorf("%s hiddenGrants %v, want %v", name, p.hiddenGrants, want.hidden)
		}
		if (p.grantCheck != nil) != want.check {
			t.Errorf("%s grantCheck set %v, want %v", name, p.grantCheck != nil, want.check)
		}
		if !p.noDPoP != want.dpop {
			t.Errorf("%s DPoP %v, want %v", name, !p.noDPoP, want.dpop)
		}
	}
}
