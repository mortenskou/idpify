package server

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
)

// Firebase compatibility (openspec change emulate-google). The project is
// demo-idpify; web is a confidential client and alice has ID alice, email
// alice@example.com and name Alice Liddell, as in the spec.

const (
	firebaseIss     = "https://securetoken.google.com/demo-idpify"
	firebaseCertMap = "/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com"
	firebaseJWKS    = "/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
)

// firebaseWith chooses the Firebase profile for demo-idpify with more
// settings (members of emulate.firebase after project_id).
func firebaseWith(settings string) string {
	return `"emulate": {"profile": "firebase", "firebase": {"project_id": "demo-idpify", ` + settings + `}},`
}

// newFirebase is a server with the Firebase profile (block), the test API,
// the spec's alice, bob with a password only, and spa usable for the code
// flow without a second factor.
func newFirebase(t *testing.T, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvJSON(t, block, func(c *config.Config) {
		withAPI(c)
		c.Users[0].ID, c.Users[0].Email, c.Users[0].Name = "alice", "alice@example.com", "Alice Liddell"
		c.Users[1].MFA, c.Users[1].TOTPSecret = "optional", ""
		c.Clients[1].MFA = "optional"
		if mutate != nil {
			mutate(c)
		}
	})
}

// firebaseFlow runs the code flow for alice at client (web or the public
// spa, with PKCE) with scope and returns the token response.
func (e *env) firebaseFlow(client, scope string) map[string]any {
	e.t.Helper()
	ru, user, pass := "http://app.test/cb", "web", "web-secret"
	verifier, challenge := pkce()
	q := url.Values{"client_id": {client}, "response_type": {"code"}, "scope": {scope}, "state": {"s"}, "nonce": {"n"}}
	if client == "spa" {
		ru, user, pass = "http://spa.test/cb", "", ""
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
	}
	q.Set("redirect_uri", ru)
	b := e.browser()
	_, body := b.follow(b.get("/authorize?" + q.Encode()))
	res, _ := b.follow(b.password(body, "alice", "alice-pass"))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(e.t, res).Get("code")}, "redirect_uri": {ru}}
	if client == "spa" {
		form.Set("client_id", "spa")
		form.Set("code_verifier", verifier)
	}
	st, tok := e.tokenAt("/token", form, user, pass)
	if st != 200 {
		e.t.Fatalf("token for %s: %d %v", client, st, tok)
	}
	return tok
}

func TestFirebaseIssuerAudience(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, nil)

	// Spec: emulation-profiles / Firebase profile chosen
	if iss := e.claimsOf(e.testToken("web", "alice", "openid"), "id_token")["iss"]; iss != firebaseIss {
		t.Errorf("ID token iss %v", iss)
	}

	// Spec: emulation-profiles / Project as audience
	for _, client := range []string{"web", "spa"} {
		tok := e.firebaseFlow(client, "openid")
		id, at := e.claimsOf(tok, "id_token"), e.claimsOf(tok, "access_token")
		if id["aud"] != "demo-idpify" || id["iss"] != firebaseIss || at["aud"] != client || at["iss"] != firebaseIss {
			t.Errorf("%s: ID token aud %v iss %v, access token aud %v iss %v", client, id["aud"], id["iss"], at["aud"], at["iss"])
		}
	}

	// Spec: emulation-profiles / Access token with another issuer
	plain := e.signedAccessToken(map[string]any{"iss": e.ts.URL, "sub": "alice", "client_id": "web", "aud": "web", "scope": "openid"})
	st, h, _ := e.call("GET", "/userinfo", nil, bearer(plain))
	wantInvalidToken(t, "an access token of the configured issuer", st, h)

	// Spec: emulation-profiles / Wrong audience fault still applies
	e.setClientFault("web", "wrong_audience")
	if aud := e.claimsOf(e.testToken("web", "alice", "openid"), "id_token")["aud"]; aud == "demo-idpify" {
		t.Errorf("wrong_audience under the profile: aud %v", aud)
	}

	// Spec: emulation-profiles / Local issuer (Firebase)
	l := newFirebase(t, firebaseWith(`"issuer": "local"`), nil)
	if iss := l.claimsOf(l.testToken("web", "alice", "openid"), "id_token")["iss"]; iss != l.ts.URL+"/demo-idpify" {
		t.Errorf("local ID token iss %v", iss)
	}
}

func TestFirebaseClaims(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, nil)

	// Spec: emulation-profiles / Claims after a password sign-in
	id := e.claimsOf(e.testToken("web", "alice", "openid"), "id_token")
	fb, _ := id["firebase"].(map[string]any)
	if id["sub"] != "alice" || id["user_id"] != "alice" || id["email"] != "alice@example.com" || id["email_verified"] != true ||
		id["name"] != "Alice Liddell" || id["auth_time"] == nil || fb == nil || fb["sign_in_provider"] != "password" ||
		!reflect.DeepEqual(fb["identities"], map[string]any{"email": []any{"alice@example.com"}}) {
		t.Errorf("ID token after a password sign-in: %v", id)
	}
	if _, ok := fb["sign_in_second_factor"]; ok {
		t.Errorf("second factor without one: %v", fb)
	}

	// Spec: emulation-profiles / TOTP second factor
	e.enableTOTP("alice")
	b := e.browser()
	_, body := b.follow(b.get("/authorize?" + with(webQuery, "scope", "openid", "acr_values", "mfa").Encode()))
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	res, _ := b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	st, tok := e.token(url.Values{"grant_type": {"authorization_code"}, "code": {callbackParams(t, res).Get("code")},
		"redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		t.Fatalf("token after TOTP: %d %v", st, tok)
	}
	if fb, _ := e.claimsOf(tok, "id_token")["firebase"].(map[string]any); fb["sign_in_second_factor"] != "totp" || fb["sign_in_provider"] != "password" {
		t.Errorf("firebase after a TOTP sign-in: %v", fb)
	}

	// Spec: emulation-profiles / Custom firebase claim
	c := newFirebase(t, firebaseBlock, func(c *config.Config) {
		c.Users[0].Claims = map[string]any{"firebase": map[string]any{"sign_in_provider": "google.com",
			"identities": map[string]any{"google.com": []any{"1234567890"}}}}
	})
	fb, _ = c.claimsOf(c.testToken("web", "alice", "openid"), "id_token")["firebase"].(map[string]any)
	if fb["sign_in_provider"] != "google.com" || !reflect.DeepEqual(fb["identities"], map[string]any{"google.com": []any{"1234567890"}}) {
		t.Errorf("custom firebase claim: %v", fb)
	}

	// Spec: emulation-profiles / User without email
	n := newFirebase(t, firebaseBlock, func(c *config.Config) { c.Users[1].Email = "" })
	id = n.claimsOf(n.testToken("web", "bob", "openid email"), "id_token")
	fb, _ = id["firebase"].(map[string]any)
	if _, ok := id["email"]; ok || id["email_verified"] != nil || !reflect.DeepEqual(fb["identities"], map[string]any{}) {
		t.Errorf("ID token of a user without email: %v", id)
	}
}

func TestFirebaseKeys(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, nil)

	// Spec: emulation-profiles / Keys verify the ID token
	id := e.testToken("web", "alice", "openid")["id_token"].(string)
	kid := jwtHeader(t, id)["kid"].(string)
	for _, path := range []string{firebaseCertMap, strings.Replace(firebaseCertMap, "@", "%40", 1)} {
		certs, cc := e.googleCerts(path)
		if c := certs[kid]; c == nil || !verifyJWS(id, "RS256", c.PublicKey) || cc != "public, max-age=3600" {
			t.Errorf("%s: the ID token does not verify with the certificate for %s (Cache-Control %q)", path, kid, cc)
		}
	}
	for _, path := range []string{firebaseJWKS, strings.Replace(firebaseJWKS, "@", "%40", 1)} {
		if !e.verifiesAt(path, id) {
			t.Errorf("%s: the ID token does not verify", path)
		}
	}

	// Spec: emulation-profiles / Discovery for the project
	d := e.discovery("/demo-idpify/.well-known/openid-configuration")
	if d["issuer"] != firebaseIss || d["jwks_uri"] != e.ts.URL+firebaseJWKS {
		t.Errorf("project discovery: issuer %v, jwks_uri %v", d["issuer"], d["jwks_uri"])
	}

	// Spec: emulation-profiles / Other project or no profile
	if res, _ := e.browser().get("/other-project/.well-known/openid-configuration"); res.StatusCode != 404 {
		t.Errorf("another project's discovery: %d", res.StatusCode)
	}
	n := newEnvJSON(t, "", nil)
	for _, p := range []string{firebaseCertMap, firebaseJWKS, "/demo-idpify/.well-known/openid-configuration"} {
		if res, _ := n.browser().get(p); res.StatusCode != 404 {
			t.Errorf("%s without the profile: %d", p, res.StatusCode)
		}
	}
}

// Characterisation: refresh and the password grant go through buildTokens,
// so they get the Firebase shape from the profile's hooks.
func TestFirebaseFlows(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, func(c *config.Config) { c.TestMode.PasswordGrant = true })

	// Spec: emulation-profiles / Refresh keeps auth_time
	tok := e.firebaseFlow("web", "openid offline_access")
	first := e.claimsOf(tok, "id_token")
	time.Sleep(1100 * time.Millisecond) // a later iat, in seconds
	st, out := e.refreshWith(tok["refresh_token"].(string))
	if st != 200 {
		t.Fatalf("refresh: %d %v", st, out)
	}
	again := e.claimsOf(out, "id_token")
	if again["auth_time"] != first["auth_time"] || again["sub"] != first["sub"] || again["aud"] != "demo-idpify" ||
		!laterIat(again, first) {
		t.Errorf("refreshed ID token %v, first %v", again, first)
	}

	// Spec: emulation-profiles / Password grant
	st, out = e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"alice-pass"}, "scope": {"openid"}}, "web", "web-secret")
	if fb, _ := e.claimsOf(out, "id_token")["firebase"].(map[string]any); st != 200 || fb["sign_in_provider"] != "password" {
		t.Errorf("password grant: %d %v", st, out)
	}
	st, out = e.tokenAt("/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"wrong"}, "scope": {"openid"}}, "web", "web-secret")
	if st != 400 || out["error"] != "invalid_grant" || out["id_token"] != nil || out["access_token"] != nil {
		t.Errorf("password grant with a wrong password: %d %v", st, out)
	}
}

func TestFirebaseWrongProject(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, nil)

	// Spec: emulation-profiles / Token from another project
	e.setClientFault("web", "firebase_wrong_project")
	id := e.testToken("web", "alice", "openid")["id_token"].(string)
	c := e.idClaims(id)
	if c["aud"] != "wrong-project-id" || c["iss"] != "https://securetoken.google.com/wrong-project-id" || !e.verifiesAt(firebaseJWKS, id) {
		t.Errorf("wrong project: aud %v, iss %v", c["aud"], c["iss"])
	}

	// The built-in faults keep working under the profile.
	e.setClientFault("web", "expired")
	if exp, _ := decodeClaims(t, e.testToken("web", "alice", "openid")["id_token"].(string))["exp"].(float64); int64(exp) >= time.Now().Unix() {
		t.Errorf("expired: exp %v", exp)
	}
	for _, fault := range []string{"bad_signature", "unknown_kid"} {
		e.setClientFault("web", fault)
		if e.verifiesAt(firebaseJWKS, e.testToken("web", "alice", "openid")["id_token"].(string)) {
			t.Errorf("%s: the ID token verifies", fault)
		}
	}
}

func TestFirebaseOverview(t *testing.T) {
	t.Parallel()
	e := newFirebase(t, firebaseBlock, nil)

	// Spec: emulation-profiles / Overview rows (Firebase)
	_, body := e.browserSignedIn("admin", "admin-pass").get("/admin")
	if m := instanceRow.FindStringSubmatch(body); m == nil || strings.TrimSpace(m[1]) != "Firebase Authentication" {
		t.Errorf("Instance card row: %v", m)
	}
	for _, want := range []string{"<code>demo-idpify</code>", "<code>" + firebaseIss + "</code>",
		"<code>" + e.ts.URL + firebaseCertMap + "</code>", "<code>" + e.ts.URL + firebaseJWKS + "</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("overview under the Firebase profile lacks %s", want)
		}
	}

	// Spec: emulation-profiles / Not an administrator (Firebase)
	res, body := e.browserSignedIn("alice", "alice-pass").get("/admin")
	if res.StatusCode != 403 || strings.Contains(body, "Firebase") || strings.Contains(body, "Emulation profile") {
		t.Errorf("/admin for a user: %d, names the profile: %v", res.StatusCode, strings.Contains(body, "Firebase"))
	}
}

// laterIat reports whether a's iat is after b's.
func laterIat(a, b map[string]any) bool {
	x, _ := jose.NumericClaim(a, "iat")
	y, _ := jose.NumericClaim(b, "iat")
	return x > y
}
