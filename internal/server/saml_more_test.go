package server

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

const (
	spEntity = "http://sp.test/metadata"
	samlNS   = `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`
)

// ---- helpers ----

// authnRequest builds an AuthnRequest from the seeded SP. attrs are extra
// attributes on the root; inner is extra child XML.
func authnRequest(id, attrs, inner string) string {
	return `<samlp:AuthnRequest ` + samlNS + ` ID="` + id + `" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" ` + attrs +
		`><saml:Issuer>` + spEntity + `</saml:Issuer>` + inner + `</samlp:AuthnRequest>`
}

func ssoURL(req, relay string) string {
	q := url.Values{"SAMLRequest": {deflateB64(req)}}
	if relay != "" {
		q.Set("RelayState", relay)
	}
	return "/saml/sso?" + q.Encode()
}

// samlResponse extracts the SAMLResponse XML posted to the SP.
func samlResponse(t *testing.T, body string) (acs, xml, relay string) {
	t.Helper()
	acs, f := samlPost(t, body)
	if f["SAMLResponse"] == "" {
		t.Fatalf("no SAMLResponse in:\n%s", body)
	}
	return acs, b64x(t, f["SAMLResponse"]), f["RelayState"]
}

var (
	reAssertion = regexp.MustCompile(`(?s)<saml:Assertion .*</saml:Assertion>`)
	reNameID    = regexp.MustCompile(`<saml:NameID Format="([^"]+)">([^<]*)</saml:NameID>`)
	reAttr      = regexp.MustCompile(`(?s)<saml:Attribute Name="([^"]+)"[^>]*>(.*?)</saml:Attribute>`)
	reAttrVal   = regexp.MustCompile(`<saml:AttributeValue[^>]*>([^<]*)</saml:AttributeValue>`)
)

func samlAttrs(xml string) map[string]string {
	out := map[string]string{}
	for _, m := range reAttr.FindAllStringSubmatch(xml, -1) {
		var vals []string
		for _, v := range reAttrVal.FindAllStringSubmatch(m[2], -1) {
			vals = append(vals, v[1])
		}
		out[m[1]] = strings.Join(vals, "|")
	}
	return out
}

func (e *env) idpCert() *x509.Certificate {
	c, err := x509.ParseCertificate(e.srv.keys().current.certDER)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) updateSP(entity string, fn func(*store.ServiceProvider)) {
	e.t.Helper()
	sp, err := e.srv.store.SP(entity)
	if err != nil {
		e.t.Fatal(err)
	}
	fn(sp)
	if err := e.srv.store.PutSP(sp, entity, false); err != nil {
		e.t.Fatal(err)
	}
}

// signedQuery signs a Redirect-binding message as the SP would and returns
// the raw query string.
func signedQuery(t *testing.T, param, xml, relay string, key *rsa.PrivateKey) string {
	t.Helper()
	u, err := saml.RedirectURL("http://idp.invalid/x", param, xml, relay, key)
	if err != nil {
		t.Fatal(err)
	}
	pu, _ := url.Parse(u)
	return pu.RawQuery
}

// ---- metadata ----

func TestSAMLMetadataEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	res, md := b.get("/saml/metadata")
	// Spec: saml / Metadata document
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/samlmetadata+xml" || res.Header.Get("Content-Disposition") != "" {
		t.Fatalf("metadata: %d %v", res.StatusCode, res.Header)
	}
	// Spec: saml / Endpoints and certificate
	for _, want := range []string{
		`entityID="` + e.ts.URL + `"`,
		`Location="` + e.ts.URL + `/saml/sso"`,
		`Location="` + e.ts.URL + `/saml/slo"`,
		`<ds:X509Certificate>` + base64.StdEncoding.EncodeToString(e.srv.keys().current.certDER) + `</ds:X509Certificate>`,
	} {
		if !strings.Contains(md, want) {
			t.Errorf("metadata lacks %s", want)
		}
	}
	// Spec: saml / Download
	res, md2 := b.get("/saml/metadata?download")
	if res.Header.Get("Content-Disposition") != `attachment; filename="idp-metadata.xml"` || md2 != md {
		t.Fatalf("download: %v", res.Header)
	}
}

// ---- request validation ----

func TestSAMLRequestValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	get := func(what, path string, status int, want string) {
		t.Helper()
		res, body := b.get(path)
		wantStatus(t, what, res, body, status, want)
	}

	// Spec: saml / Other method (SSO)
	req, _ := http.NewRequest("PUT", e.ts.URL+"/saml/sso", nil)
	res, err := b.c.Do(req)
	if err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT /saml/sso: %v %v", res, err)
	}
	// Spec: saml / Missing or undecodable request
	get("no request", "/saml/sso", 400, "Invalid SAML request")
	get("bad base64", "/saml/sso?SAMLRequest=%21%21%21", 400, "Invalid SAML request")
	get("not deflated", "/saml/sso?SAMLRequest="+url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("plain text"))), 400, "Invalid SAML request")
	// Spec: saml / Not XML or wrong root
	get("not XML", ssoURL("this is not xml", ""), 400, "Invalid SAML request")
	// Spec: saml / Document type declaration
	get("DTD", ssoURL(`<!DOCTYPE x [<!ENTITY e "x">]>`+authnRequest("_a", "", ""), ""), 400, "Invalid SAML request")
	get("wrong root", ssoURL(`<samlp:LogoutRequest `+samlNS+` ID="_a" Version="2.0"><saml:Issuer>`+spEntity+`</saml:Issuer></samlp:LogoutRequest>`, ""), 400, "Invalid SAML request")
	// Spec: saml / Unknown service provider (SSO)
	get("unknown SP", ssoURL(strings.Replace(authnRequest("_a", "", ""), spEntity, "http://evil.test", 1), ""), 400, "Unknown service provider")
	// Spec: saml / Unregistered ACS URL
	get("unregistered ACS", ssoURL(authnRequest("_a", `AssertionConsumerServiceURL="http://evil.test/acs"`, ""), ""), 400, "Invalid AssertionConsumerServiceURL")
	// Spec: saml / Unsupported response binding
	get("unsupported response binding", ssoURL(authnRequest("_a", `ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"`, ""), ""), 400, "Unsupported binding")

	res2, body := b.post("/saml/sso", url.Values{"SAMLRequest": {"!!!"}})
	wantStatus(t, "POST bad base64", res2, body, 400, "Invalid SAML request")
	res2, body = b.post("/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("<nope/>"))}})
	wantStatus(t, "POST wrong root", res2, body, 400, "Invalid SAML request")

	// The POST binding and an explicit POST response binding are accepted.
	res2, _ = b.post("/saml/sso", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(
		authnRequest("_ok", `ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="http://sp.test/acs"`, "")))}, "RelayState": {"r"}})
	// Spec: saml / POST binding
	// Spec: saml / Registered ACS URL and POST binding named explicitly
	if res2.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res2.Header.Get("Location"), "/saml/resume?req=") {
		t.Fatalf("valid POST request: %d %s", res2.StatusCode, res2.Header.Get("Location"))
	}

	// Signature requirements on the Redirect binding.
	spKey, spCert := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Certificate, sp.RequireSignedRequests = spCert, true })
	// Spec: saml / Unsigned Redirect request when required
	get("unsigned but required", ssoURL(authnRequest("_a", "", ""), ""), 400, "Unsigned request")
	otherKey, _ := spKeyPair(t)
	// Spec: saml / Signed by another key
	get("signed with the wrong key", "/saml/sso?"+signedQuery(t, "SAMLRequest", authnRequest("_a", "", ""), "", otherKey), 400, "Request signature invalid")
	q := signedQuery(t, "SAMLRequest", authnRequest("_a", "", ""), "rs", spKey)
	// Spec: saml / Tampered message or RelayState
	get("tampered RelayState", "/saml/sso?"+strings.Replace(q, "RelayState=rs", "RelayState=xx", 1), 400, "Request signature invalid")
	res, _ = b.get("/saml/sso?" + q)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("validly signed request: %d", res.StatusCode)
	}

	// A broken certificate on the SP is a server-side configuration error.
	sp, _ := e.srv.store.SP(spEntity)
	sp.Certificate, sp.RequireSignedRequests = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", false
	e.srv.store.PutSP(sp, spEntity, false)
	// Spec: saml / Unparsable certificate registered
	get("broken SP certificate", ssoURL(authnRequest("_a", "", ""), ""), 500, "SP certificate invalid")

	// Resume and IdP-initiated with unknown targets.
	// Spec: saml / Unknown request
	get("resume unknown", "/saml/resume?req=nope", 400, "Login request expired")
	e.srv.pending.put("oidc-req", &Pending{ID: "oidc-req", Kind: "oidc"}, time.Minute)
	// Spec: saml / OIDC request at the SAML resume endpoint
	get("resume an OIDC request at the SAML endpoint", "/saml/resume?req=oidc-req", 400, "Login request expired")
	// Spec: saml / Unknown service provider (SSO)
	get("IdP-initiated unknown SP", "/saml/idp-init?sp="+url.QueryEscape("http://evil.test"), 404, "Unknown service provider")
}

// ---- NameID formats and attributes ----

func TestSAMLNameIDAndAttributes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	alice := e.user("alice")
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error {
		u.Claims = map[string]any{"dept": "R&D", "roles": []any{"dev", "ops"}, "level": float64(3)}
		return nil
	})
	b, _ := e.signIn("alice", "alice-pass")
	response := func(req string) string {
		t.Helper()
		// Spec: saml / Signed-in user
		res, body := b.follow(b.get(ssoURL(req, "")))
		if res.StatusCode != 200 {
			t.Fatalf("SSO: %d", res.StatusCode)
		}
		_, xml, _ := samlResponse(t, body)
		return xml
	}
	nameID := func(xml string) (format, value string) {
		t.Helper()
		m := reNameID.FindStringSubmatch(xml)
		if m == nil {
			t.Fatalf("no NameID in %s", xml)
		}
		return m[1], m[2]
	}

	// SP default (email), and attributes.
	xml := response(authnRequest("_n1", "", ""))
	// Spec: saml / Email by default
	if f, v := nameID(xml); f != saml.NameIDEmail || v != "alice@x.test" {
		t.Fatalf("default NameID %s %s", f, v)
	}
	attrs := samlAttrs(xml)
	// Spec: saml / Full profile
	for k, want := range map[string]string{"username": "alice", "uid": alice.ID, "email": "alice@x.test", "name": "Alice",
		"groups": "eng", "dept": "R&amp;D", "roles": "dev|ops", "level": "3", "amr": "pwd"} {
		if attrs[k] != want {
			t.Errorf("attribute %s = %q, want %q", k, attrs[k], want)
		}
	}
	// Spec: saml / Single factor
	if !strings.Contains(xml, saml.ACPasswordProtected) || strings.Contains(xml, saml.ACRefedsMFA) {
		t.Fatal("single-factor login not reported as PasswordProtectedTransport")
	}

	// NameIDPolicy overrides the SP default for the formats we support.
	policy := func(f string) string { return `<samlp:NameIDPolicy Format="` + f + `"/>` }
	// Spec: saml / Persistent requested
	if f, v := nameID(response(authnRequest("_n2", "", policy(saml.NameIDPersistent)))); f != saml.NameIDPersistent || v != alice.ID {
		t.Fatalf("persistent NameID %s %s", f, v)
	}
	_, t1 := nameID(response(authnRequest("_n3", "", policy(saml.NameIDTransient))))
	f, t2 := nameID(response(authnRequest("_n4", "", policy(saml.NameIDTransient))))
	// Spec: saml / Transient requested
	if f != saml.NameIDTransient || t1 == t2 || t1 == alice.ID || strings.Contains(t1, "alice") {
		t.Fatalf("transient NameIDs %q %q", t1, t2)
	}
	// An unsupported requested format is ignored in favour of the SP's setting.
	// Spec: saml / Unsupported format requested
	if f, v := nameID(response(authnRequest("_n5", "", policy("urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos")))); f != saml.NameIDEmail || v != "alice@x.test" {
		t.Fatalf("unsupported NameIDPolicy: %s %s", f, v)
	}

	// SP configured for unspecified: the username.
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.NameIDFormat = saml.NameIDUnspecified })
	// Spec: saml / Unspecified configured
	if f, v := nameID(response(authnRequest("_n6", "", ""))); f != saml.NameIDUnspecified || v != "alice" {
		t.Fatalf("unspecified NameID %s %s", f, v)
	}

	// Email format for a user without an email falls back to the username,
	// and empty profile fields produce no attributes.
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.NameIDFormat = saml.NameIDEmail })
	e.srv.store.UpdateUser(alice.ID, func(u *store.User) error { u.Email, u.Name, u.Groups, u.Claims = "", "", nil, nil; return nil })
	xml = response(authnRequest("_n7", "", ""))
	// Spec: saml / Email format without an email address
	if _, v := nameID(xml); v != "alice" {
		t.Fatalf("NameID without email: %s", v)
	}
	attrs = samlAttrs(xml)
	// Spec: saml / Empty profile
	for _, k := range []string{"email", "name", "groups", "dept"} {
		if _, ok := attrs[k]; ok {
			t.Errorf("empty attribute %s was sent", k)
		}
	}
	if attrs["username"] != "alice" || attrs["amr"] != "pwd" {
		t.Fatalf("attributes %v", attrs)
	}
}

// ---- IsPassive, ForceAuthn, requested MFA ----

func TestSAMLPassiveForceAndStepUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.enableTOTP("alice")

	// IsPassive without a session: NoPassive goes back to the SP.
	b := e.browser()
	res, body := b.follow(b.get(ssoURL(authnRequest("_p1", `IsPassive="true"`, ""), "relay-1")))
	acs, xml, relay := samlResponse(t, body)
	// Spec: saml / Passive without a session
	if res.StatusCode != 200 || acs != "http://sp.test/acs" || relay != "relay-1" || !strings.Contains(xml, `InResponseTo="_p1"`) ||
		!strings.Contains(xml, saml.StatusNoPassive) || !strings.Contains(xml, saml.StatusResponder) || strings.Contains(xml, "<saml:Assertion") {
		t.Fatalf("NoPassive response: %d %s %s", res.StatusCode, acs, xml)
	}

	// Sign in with a password only (policy "none" client, so no MFA prompt).
	e.srv.store.PutClient(&store.Client{ID: "nomfa", Secret: "s", RedirectURIs: []string{"http://nomfa.test/cb"}, MFA: store.MFANone}, true)
	b, flow := e.startLogin("/authorize?client_id=nomfa&response_type=code&scope=openid")
	b.follow(b.password(`name="flow" value="`+flow+`"`, "alice", "alice-pass"))
	if !b.holdsSession() {
		t.Fatal("setup: alice not signed in")
	}

	// IsPassive with a session works.
	_, body = b.follow(b.get(ssoURL(authnRequest("_p2", `IsPassive="true"`, ""), "")))
	// Spec: saml / Passive with a session
	if _, xml, _ = samlResponse(t, body); !strings.Contains(xml, saml.StatusSuccess) || !strings.Contains(xml, "<saml:Assertion") {
		t.Fatalf("passive with session: %s", xml)
	}
	// IsPassive when a step-up would be needed: NoPassive.
	mfaCtx := `<samlp:RequestedAuthnContext><saml:AuthnContextClassRef>` + saml.ACRefedsMFA + `</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>`
	_, body = b.follow(b.get(ssoURL(authnRequest("_p3", `IsPassive="true"`, mfaCtx), "")))
	// Spec: saml / Passive when a second factor would be needed
	if _, xml, _ = samlResponse(t, body); !strings.Contains(xml, saml.StatusNoPassive) {
		t.Fatalf("passive needing MFA: %s", xml)
	}

	// Requested MFA with a single-factor session: step-up, no password again.
	// Spec: sign-in / Step-up from SAML
	res, body = b.follow(b.get(ssoURL(authnRequest("_p4", "", mfaCtx), "")))
	if res.StatusCode != 200 || !strings.Contains(body, "authenticator app") || strings.Contains(body, `name="password"`) {
		t.Fatalf("expected the second-factor page: %d", res.StatusCode)
	}
	res, body = b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	if res.StatusCode != 200 {
		t.Fatalf("after the second factor: %d", res.StatusCode)
	}
	_, xml, _ = samlResponse(t, body)
	// Spec: saml / MFA context requested
	// Spec: saml / Two factors
	if !strings.Contains(xml, saml.ACRefedsMFA) || !strings.Contains(xml, `InResponseTo="_p4"`) || samlAttrs(xml)["amr"] != "pwd|otp|mfa" {
		t.Fatalf("step-up response: %s", xml)
	}

	// ForceAuthn: the session is not enough, but one fresh login is.
	res, body = b.follow(b.get(ssoURL(authnRequest("_p5", `ForceAuthn="true"`, ""), "")))
	if res.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Fatalf("ForceAuthn did not ask for login: %d", res.StatusCode)
	}
	e.srv.store.UpdateUser(e.user("alice").ID, func(u *store.User) error { u.TOTPLastStep = 0; return nil })
	_, body = b.follow(b.password(body, "alice", "alice-pass"))
	res, body = b.follow(b.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	// Spec: saml / ForceAuthn with a session
	if _, xml, _ = samlResponse(t, body); !strings.Contains(xml, `InResponseTo="_p5"`) || !strings.Contains(xml, "<saml:Assertion") {
		t.Fatalf("ForceAuthn response: %d %s", res.StatusCode, xml)
	}
}

// ---- fault injection ----

func TestSAMLFaults(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cert := e.idpCert()
	b, _ := e.signIn("alice", "alice-pass")
	response := func(fault string, signResponse bool) string {
		t.Helper()
		e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.Fault, sp.SignResponse = fault, signResponse })
		_, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
		_, xml, _ := samlResponse(t, body)
		return xml
	}
	// assertionOK verifies the Assertion's own signature independently of
	// the Response around it.
	assertionErr := func(xml string) error {
		t.Helper()
		a := reAssertion.FindString(xml)
		if a == "" {
			t.Fatalf("no assertion in %s", xml)
		}
		return saml.VerifyXMLSignature([]byte(a), cert)
	}
	notOnOrAfter := func(xml string) time.Time {
		t.Helper()
		m := regexp.MustCompile(`<saml:Conditions NotBefore="[^"]+" NotOnOrAfter="([^"]+)"`).FindStringSubmatch(xml)
		if m == nil {
			t.Fatalf("no Conditions in %s", xml)
		}
		ts, err := time.Parse(time.RFC3339, m[1])
		if err != nil {
			t.Fatal(err)
		}
		return ts
	}
	issuers := func(xml string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`<saml:Issuer>([^<]*)</saml:Issuer>`).FindAllStringSubmatch(xml, -1) {
			out = append(out, m[1])
		}
		return out
	}
	audience := func(xml string) string {
		m := regexp.MustCompile(`<saml:Audience>([^<]*)</saml:Audience>`).FindStringSubmatch(xml)
		if m == nil {
			t.Fatalf("no Audience in %s", xml)
		}
		return m[1]
	}

	// Baseline, with and without a signed Response.
	// Spec: saml / Assertion signature
	// Spec: saml / Sign response on
	// Spec: saml / Sign response off
	for _, signResponse := range []bool{false, true} {
		xml := response("", signResponse)
		if err := assertionErr(xml); err != nil {
			t.Fatalf("baseline assertion signature (signResponse=%v): %v", signResponse, err)
		}
		if err := saml.VerifyXMLSignature([]byte(xml), cert); signResponse && err != nil {
			t.Fatalf("baseline Response signature: %v", err)
		} else if !signResponse && err == nil {
			t.Fatal("Response is signed although sign_response is off")
		}
		// Spec: saml / Audience and validity
		if audience(xml) != spEntity || !notOnOrAfter(xml).After(time.Now()) {
			t.Fatalf("baseline conditions: %s", xml)
		}
		for _, iss := range issuers(xml) {
			if iss != e.ts.URL {
				t.Fatalf("baseline issuer %q", iss)
			}
		}
		// Spec: saml / IdP-initiated sign-in
		if !strings.Contains(xml, `Destination="http://sp.test/acs"`) || strings.Contains(xml, "InResponseTo") {
			t.Fatalf("IdP-initiated response envelope: %s", xml)
		}
	}

	// Spec: fault-injection / Expired assertion
	// expired: correctly signed, but its validity window is in the past.
	xml := response(saml.FaultExpired, true)
	if err := assertionErr(xml); err != nil {
		t.Fatalf("expired fault broke the signature: %v", err)
	}
	if !notOnOrAfter(xml).Before(time.Now()) {
		t.Fatalf("expired fault: NotOnOrAfter %v is in the future", notOnOrAfter(xml))
	}

	// Spec: fault-injection / Wrong audience or issuer
	// wrong_audience / wrong_issuer: correctly signed, wrong content.
	xml = response(saml.FaultWrongAudience, false)
	if err := assertionErr(xml); err != nil || audience(xml) == spEntity {
		t.Fatalf("wrong_audience: err=%v audience=%s", err, audience(xml))
	}
	xml = response(saml.FaultWrongIssuer, false)
	if err := assertionErr(xml); err != nil {
		t.Fatalf("wrong_issuer broke the signature: %v", err)
	}
	for _, iss := range issuers(xml) {
		if iss == e.ts.URL {
			t.Fatalf("wrong_issuer: issuer is still %q", iss)
		}
	}

	// Spec: fault-injection / Invalid signature
	// bad_signature: a signature is present but doesn't verify.
	xml = response(saml.FaultBadSignature, false)
	if !strings.Contains(xml, "<ds:SignatureValue>") {
		t.Fatal("bad_signature: no signature at all")
	}
	if err := assertionErr(xml); err == nil {
		t.Fatal("bad_signature: the assertion still verifies")
	}

	// Spec: fault-injection / Unsigned
	// unsigned: nothing is signed, even with sign_response on.
	xml = response(saml.FaultUnsigned, true)
	if strings.Contains(xml, "ds:Signature") {
		t.Fatal("unsigned fault: a signature is present")
	}
	if err := assertionErr(xml); err == nil {
		t.Fatal("unsigned fault: the assertion verifies")
	}
}

// ---- cancel, removed SP, broken encryption settings ----

func TestSAMLCancelAndBrokenSP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// The user cancels: AuthnFailed is posted back to the SP.
	b := e.browser()
	b.follow(b.get(ssoURL(authnRequest("_c1", "", ""), "relay-c")))
	res, body := b.cancel()
	acs, xml, relay := samlResponse(t, body)
	// Spec: sign-in / Cancel a SAML sign-in
	if res.StatusCode != 200 || acs != "http://sp.test/acs" || relay != "relay-c" || !strings.Contains(xml, `InResponseTo="_c1"`) ||
		!strings.Contains(xml, "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed") || strings.Contains(xml, "<saml:Assertion") {
		t.Fatalf("cancel response: %d %s", res.StatusCode, xml)
	}
	if b.holdsSession() {
		t.Fatal("cancel created a session")
	}

	// Assertion encryption switched on without a usable certificate.
	b, _ = e.signIn("alice", "alice-pass")
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.EncryptAssertions = true })
	res, body = b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
	// Spec: saml / Encryption on without a certificate
	wantStatus(t, "encryption without certificate", res, body, 500, "no encryption certificate is configured")
	if strings.Contains(body, "SAMLResponse") {
		t.Fatal("an unencrypted response was sent although encryption is required")
	}

	// The SP is deleted while the user is signing in.
	b2 := e.browser()
	_, body = b2.follow(b2.get(ssoURL(authnRequest("_c2", "", ""), "")))
	e.srv.store.DeleteSP(spEntity)
	res, body = b2.follow(b2.password(body, "alice", "alice-pass"))
	// Spec: saml / Service provider removed during sign-in
	wantStatus(t, "SP removed during sign-in", res, body, 400, "removed during sign-in")
}

// ---- OIDC end_session_endpoint ----

func TestLogoutEndpoint(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const post = "http://app.test/"
	fresh := func() (*browser, string) {
		t.Helper()
		b, tok := e.webTokens(webQuery)
		return b, tok["id_token"].(string)
	}
	logout := func(b *browser, q url.Values) (*http.Response, string) {
		t.Helper()
		res, body := b.signOut("/logout?" + q.Encode())
		if b.holdsSession() {
			t.Fatalf("logout %v left the session alive", q)
		}
		return res, body
	}

	// No parameters: a signed-out page.
	b, _ := fresh()
	res, body := logout(b, url.Values{})
	// Spec: sessions-and-logout / Plain logout
	wantStatus(t, "plain logout", res, body, 200, "Signed out")
	// Logging out without a session is harmless.
	res, body = e.browser().signOut("/logout")
	// Spec: sessions-and-logout / Logout without a session (logout)
	wantStatus(t, "logout without session", res, body, 200, "Signed out")

	// The client is identified by id_token_hint.
	b, hint := fresh()
	res, _ = logout(b, url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {post}, "state": {"a b"}})
	// Spec: sessions-and-logout / Client named by the ID token hint
	wantRedirect(t, "logout with id_token_hint", res, post+"?state=a+b")
	// ...or client_id; state is optional.
	b, _ = fresh()
	res, _ = logout(b, url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {post}})
	// Spec: sessions-and-logout / Client named by client_id
	wantRedirect(t, "logout with client_id", res, post)
	// An explicit client_id wins over the hint's audience.
	b, hint = fresh()
	res, body = logout(b, url.Values{"client_id": {"spa"}, "id_token_hint": {hint}, "post_logout_redirect_uri": {post}})
	// Spec: sessions-and-logout / client_id overrides the hint
	wantStatus(t, "client_id overrides hint", res, body, 400, "not registered")

	// No open redirect: unregistered URIs, unknown clients and bad hints
	// end the session but don't redirect.
	for name, q := range map[string]url.Values{
		"unregistered URI": {"client_id": {"web"}, "post_logout_redirect_uri": {"http://evil.test/"}},
		"unknown client":   {"client_id": {"nope"}, "post_logout_redirect_uri": {post}},
		"no client":        {"post_logout_redirect_uri": {post}},
		"garbage hint":     {"id_token_hint": {"garbage"}, "post_logout_redirect_uri": {post}},
		"tampered hint":    {"id_token_hint": {hint[:len(hint)-4] + "AAAA"}, "post_logout_redirect_uri": {post}},
	} {
		b, _ = fresh()
		res, body = logout(b, q)
		// Spec: sessions-and-logout / Unregistered URI
		// Spec: sessions-and-logout / Unknown or missing client
		// Spec: sessions-and-logout / Invalid ID token hint
		wantStatus(t, name, res, body, 400, "not registered")
		if res.Header.Get("Location") != "" {
			t.Fatalf("%s: redirected to %s", name, res.Header.Get("Location"))
		}
	}

	// POST works as well.
	b, _ = fresh()
	res, _ = b.signOutPost(url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {post}, "state": {"s"}})
	// Spec: sessions-and-logout / Logout by POST
	wantRedirect(t, "POST logout", res, post+"?state=s")
	if b.holdsSession() {
		t.Fatal("POST logout left the session alive")
	}
	// Tokens issued before logout: the refresh token keeps working (logout
	// ends the browser session, not the grant), but userinfo still needs a
	// live user, which alice is.
	_ = body
}

// ---- Single Logout: message validation ----

func TestSLOMessageValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.browser()
	logoutReq := func(nameID, sessionIndex string) string {
		si := ""
		if sessionIndex != "" {
			si = `<samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex>`
		}
		return `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
			`</saml:Issuer><saml:NameID>` + nameID + `</saml:NameID>` + si + `</samlp:LogoutRequest>`
	}
	get := func(what, query string, status int, want string) {
		t.Helper()
		res, body := b.get("/saml/slo?" + query)
		wantStatus(t, what, res, body, status, want)
	}
	q := func(param, xml string) string { return url.Values{param: {deflateB64(xml)}}.Encode() }

	// Spec: saml / Other method (logout)
	req, _ := http.NewRequest("DELETE", e.ts.URL+"/saml/slo", nil)
	res, err := b.c.Do(req)
	if err != nil || res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /saml/slo: %v %v", res, err)
	}
	// Spec: saml / Malformed logout request
	get("nothing", "", 400, "Invalid logout request")
	get("request: bad base64", "SAMLRequest=%21%21", 400, "Invalid logout request")
	get("request: wrong root", q("SAMLRequest", authnRequest("_a", "", "")), 400, "Invalid logout request")
	// Spec: saml / Unknown service provider (logout)
	get("request: unknown SP", q("SAMLRequest", strings.Replace(logoutReq("x", ""), spEntity, "http://evil.test", 1)), 400, "Unknown service provider")
	// Spec: saml / Malformed logout response
	get("response: bad base64", "SAMLResponse=%21%21", 400, "Invalid logout response")
	get("response: wrong root", q("SAMLResponse", logoutReq("x", "")), 400, "Invalid logout response")
	res2, body := b.post("/saml/slo", url.Values{"SAMLRequest": {"!!"}})
	// Spec: saml / Malformed logout request
	wantStatus(t, "POST request: bad base64", res2, body, 400, "Invalid logout request")
	res2, body = b.post("/saml/slo", url.Values{"SAMLResponse": {"!!"}})
	// Spec: saml / Malformed logout response
	wantStatus(t, "POST response: bad base64", res2, body, 400, "Invalid logout response")

	// A LogoutResponse that belongs to no logout in progress.
	lresp := saml.BuildLogoutResponse(spEntity, e.ts.URL+"/saml/slo", "_unknown", saml.StatusSuccess, "", time.Now()).Canonical()
	res2, body = b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(lresp)}, "RelayState": {"no-such-logout"}}.Encode())
	// Spec: saml / Stray or replayed answer
	wantStatus(t, "stray LogoutResponse", res2, body, 200, "Signed out")

	// Signature requirements.
	spKey, spCert := spKeyPair(t)
	otherKey, _ := spKeyPair(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) {
		sp.Certificate, sp.RequireSignedRequests, sp.SLOURL = spCert, true, "http://sp.test/slo"
	})
	get("unsigned but required", q("SAMLRequest", logoutReq("x", "")), 400, "Unsigned logout request")
	get("wrong key", signedQuery(t, "SAMLRequest", logoutReq("x", ""), "", otherKey), 400, "Logout request signature invalid")
	res2, body = b.post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(logoutReq("x", "")))}})
	wantStatus(t, "POST unsigned but required", res2, body, 400, "Unsigned LogoutRequest")
	// Validly signed, no matching session: still answered with Success.
	res2, _ = b.get("/saml/slo?" + signedQuery(t, "SAMLRequest", logoutReq("nobody@x.test", "_nope"), "rs", spKey))
	loc, _ := url.Parse(res2.Header.Get("Location"))
	// Spec: saml / No matching session
	// Spec: saml / Session ended and answered
	if res2.StatusCode != http.StatusSeeOther || loc.Host != "sp.test" || loc.Query().Get("RelayState") != "rs" {
		t.Fatalf("signed LogoutRequest: %d %s", res2.StatusCode, loc)
	}
	if signed, err := saml.VerifyRedirectSignature(loc.RawQuery, e.idpCert()); !signed || err != nil {
		t.Fatalf("LogoutResponse signature: signed=%v err=%v", signed, err)
	}
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	if lr, err := saml.ParseLogoutResponse(data); err != nil || lr.InResponseTo != "_lr" || lr.Status.Code.Value != saml.StatusSuccess || lr.Issuer != e.ts.URL {
		t.Fatalf("LogoutResponse %+v %v", lr, err)
	}

	// A broken SP certificate is a configuration error.
	sp, _ := e.srv.store.SP(spEntity)
	sp.Certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
	e.srv.store.PutSP(sp, spEntity, false)
	get("broken SP certificate", q("SAMLRequest", logoutReq("x", "")), 500, "SP certificate invalid")
}

// ---- Single Logout: which session ends ----

func TestSLOSessionMatching(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	logoutReq := func(nameID, sessionIndex string) string {
		si := ""
		if sessionIndex != "" {
			si = `<samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex>`
		}
		return `<samlp:LogoutRequest ` + samlNS + ` ID="_lr" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
			`</saml:Issuer><saml:NameID>` + nameID + `</saml:NameID>` + si + `</samlp:LogoutRequest>`
	}
	// login signs alice in and sends an assertion to the SP.
	login := func() (*browser, string) {
		t.Helper()
		b, _ := e.signIn("alice", "alice-pass")
		_, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
		_, xml, _ := samlResponse(t, body)
		return b, regexp.MustCompile(`SessionIndex="([^"]+)"`).FindStringSubmatch(xml)[1]
	}
	// send delivers a LogoutRequest and checks the IdP answers Success.
	send := func(c *browser, xml string) {
		t.Helper()
		res, _ := c.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(xml)}}.Encode())
		loc, _ := url.Parse(res.Header.Get("Location"))
		data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
		lr, err := saml.ParseLogoutResponse(data)
		if res.StatusCode != http.StatusSeeOther || err != nil || lr.Status.Code.Value != saml.StatusSuccess {
			t.Fatalf("LogoutRequest not answered with Success: %d %v %+v", res.StatusCode, err, lr)
		}
	}

	// By cookie, no SessionIndex: the NameID must be the one this SP got.
	b, _ := login()
	send(b, logoutReq("someone-else@x.test", ""))
	if !b.holdsSession() {
		// Spec: saml / By cookie with another NameID
		t.Fatal("a LogoutRequest for another NameID ended the session")
	}
	send(b, logoutReq("alice@x.test", ""))
	if b.holdsSession() || b.signedIn() {
		// Spec: saml / By cookie with the right NameID
		t.Fatal("cookie-matched LogoutRequest did not end the session")
	}

	// By SessionIndex from a client without cookies (cross-site POST case).
	b, idx := login()
	other := e.browser()
	send(other, logoutReq("alice@x.test", "_wrong-index"))
	send(other, logoutReq("someone-else@x.test", idx))
	if !b.holdsSession() {
		// Spec: saml / Wrong SessionIndex or wrong NameID
		t.Fatal("a non-matching LogoutRequest ended the session")
	}
	send(other, logoutReq("alice@x.test", idx))
	if b.holdsSession() {
		// Spec: saml / By SessionIndex without cookies
		t.Fatal("SessionIndex-matched LogoutRequest did not end the session")
	}

	// A request with a SessionIndex ignores the sender's own cookie: bob's
	// browser can't end its own session by naming alice's NameID, and
	// alice's session is the one that ends.
	b, idx = login()
	bobB := e.browser()
	_, body := bobB.follow(bobB.get("/login"))
	_, body = bobB.follow(bobB.password(body, "bob", "bob-pass"))
	bobB.follow(bobB.post("/login/totp", url.Values{"flow": {match(t, reFlow, body)}, "code": {bobCode()}}))
	if !bobB.holdsSession() {
		t.Fatal("setup: bob not signed in")
	}
	send(bobB, logoutReq("alice@x.test", idx))
	if b.holdsSession() || !bobB.holdsSession() {
		// Spec: saml / Delivered by another user's browser
		t.Fatalf("after bob's browser relayed alice's logout: alice=%v bob=%v", b.holdsSession(), bobB.holdsSession())
	}

	// The initiating SP has no SLO endpoint: a plain signed-out page.
	b, idx = login()
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "" })
	res, body := b.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(logoutReq("alice@x.test", idx))}}.Encode())
	// Spec: saml / Initiator without a logout URL
	wantStatus(t, "initiator without SLO URL", res, body, 200, "Signed out")
	if b.holdsSession() {
		t.Fatal("session not ended")
	}
}

// ---- Single Logout: answers from SPs ----

func TestSLOResponseHandling(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	otherKey, _ := spKeyPair(t)
	blk, _ := pem.Decode([]byte(spCert))
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL, sp.Certificate = "http://sp.test/slo", spCert })

	// start signs alice in at the SP, starts logout at the IdP and returns
	// the LogoutRequest ID and RelayState the SP received.
	start := func() (b *browser, reqID, relay string) {
		t.Helper()
		b, _ = e.signIn("alice", "alice-pass")
		b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(spEntity)))
		res, _ := b.signOut("/logout")
		loc, _ := url.Parse(res.Header.Get("Location"))
		// Spec: saml / Logout started at the identity provider
		if res.StatusCode != http.StatusSeeOther || loc.Host != "sp.test" {
			t.Fatalf("logout did not go to the SP: %d %s", res.StatusCode, loc)
		}
		if signed, err := saml.VerifyRedirectSignature(loc.RawQuery, e.idpCert()); !signed || err != nil {
			t.Fatalf("LogoutRequest signature: signed=%v err=%v", signed, err)
		}
		data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
		lr, err := saml.ParseLogoutRequest(data)
		if err != nil || lr.NameID.Value != "alice@x.test" || lr.Issuer != e.ts.URL {
			t.Fatalf("LogoutRequest %+v %v", lr, err)
		}
		return b, lr.ID, loc.Query().Get("RelayState")
	}
	answer := func(inResponseTo, issuer, status string) *saml.Node {
		return saml.BuildLogoutResponse(issuer, e.ts.URL+"/saml/slo", inResponseTo, status, "", time.Now())
	}
	// outcome reports whether the final page lists the SP as signed out.
	outcome := func(what string, res *http.Response, body string) bool {
		t.Helper()
		if res.StatusCode != 200 || !strings.Contains(body, spEntity) {
			t.Fatalf("%s: final page %d\n%s", what, res.StatusCode, body)
		}
		ok, failed := strings.Contains(body, "Signed out</span>"), strings.Contains(body, "Not confirmed")
		if ok == failed {
			t.Fatalf("%s: ambiguous final page\n%s", what, body)
		}
		return ok
	}
	viaRedirect := func(b *browser, query string) (*http.Response, string) { return b.get("/saml/slo?" + query) }
	viaPOST := func(b *browser, n *saml.Node, relay string) (*http.Response, string) {
		return b.post("/saml/slo", url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(n.Canonical()))}, "RelayState": {relay}})
	}

	// Redirect binding.
	b, id, relay := start()
	res, body := viaRedirect(b, signedQuery(t, "SAMLResponse", answer(id, spEntity, saml.StatusSuccess).Canonical(), relay, spKey))
	if !outcome("signed redirect", res, body) {
		// Spec: saml / Valid answers
		t.Fatal("validly signed LogoutResponse not accepted")
	}
	b, id, relay = start()
	res, body = viaRedirect(b, url.Values{"SAMLResponse": {deflateB64(answer(id, spEntity, saml.StatusSuccess).Canonical())}, "RelayState": {relay}}.Encode())
	if !outcome("unsigned redirect", res, body) {
		t.Fatal("unsigned LogoutResponse not accepted")
	}
	b, id, relay = start()
	res, body = viaRedirect(b, signedQuery(t, "SAMLResponse", answer(id, spEntity, saml.StatusSuccess).Canonical(), relay, otherKey))
	if outcome("wrong-key redirect", res, body) {
		// Spec: saml / Answer signed with the wrong key
		t.Fatal("LogoutResponse signed with the wrong key was accepted")
	}

	// POST binding.
	b, id, relay = start()
	n := answer(id, spEntity, saml.StatusSuccess)
	if err := saml.Sign(n, spKey, blk.Bytes); err != nil {
		t.Fatal(err)
	}
	res, body = viaPOST(b, n, relay)
	if !outcome("signed POST", res, body) {
		t.Fatal("validly signed POST LogoutResponse not accepted")
	}
	b, id, relay = start()
	n = answer(id, spEntity, saml.StatusSuccess)
	saml.Sign(n, otherKey, blk.Bytes)
	res, body = viaPOST(b, n, relay)
	if outcome("wrong-key POST", res, body) {
		// Spec: saml / Answer signed with the wrong key
		t.Fatal("POST LogoutResponse signed with the wrong key was accepted")
	}
	b, id, relay = start()
	res, body = viaPOST(b, answer(id, spEntity, saml.StatusSuccess), relay)
	if !outcome("unsigned POST", res, body) {
		// Spec: saml / Valid answers
		t.Fatal("unsigned POST LogoutResponse not accepted")
	}

	// A provider set to require signed requests must sign its answers too.
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.RequireSignedRequests = true })
	b, id, relay = start()
	res, body = viaRedirect(b, url.Values{"SAMLResponse": {deflateB64(answer(id, spEntity, saml.StatusSuccess).Canonical())}, "RelayState": {relay}}.Encode())
	if outcome("unsigned redirect, signatures required", res, body) {
		// Spec: saml / Unsigned answer when signatures are required
		t.Fatal("unsigned LogoutResponse accepted from a provider that requires signatures")
	}
	b, id, relay = start()
	res, body = viaPOST(b, answer(id, spEntity, saml.StatusSuccess), relay)
	if outcome("unsigned POST, signatures required", res, body) {
		// Spec: saml / Unsigned answer when signatures are required
		t.Fatal("unsigned POST LogoutResponse accepted from a provider that requires signatures")
	}
	b, id, relay = start()
	res, body = viaRedirect(b, signedQuery(t, "SAMLResponse", answer(id, spEntity, saml.StatusSuccess).Canonical(), relay, spKey))
	if !outcome("signed redirect, signatures required", res, body) {
		// Spec: saml / Signed answer when signatures are required
		t.Fatal("validly signed LogoutResponse not accepted from a provider that requires signatures")
	}
	b, id, relay = start()
	n = answer(id, spEntity, saml.StatusSuccess)
	if err := saml.Sign(n, spKey, blk.Bytes); err != nil {
		t.Fatal(err)
	}
	res, body = viaPOST(b, n, relay)
	if !outcome("signed POST, signatures required", res, body) {
		// Spec: saml / Signed answer when signatures are required
		t.Fatal("validly signed POST LogoutResponse not accepted from a provider that requires signatures")
	}
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.RequireSignedRequests = false })

	// Answers that don't match the request we sent.
	b, _, relay = start()
	res, body = viaPOST(b, answer("_some-other-request", spEntity, saml.StatusSuccess), relay)
	if outcome("wrong InResponseTo", res, body) {
		// Spec: saml / Answer for another request, from another issuer, or with a failure status
		t.Fatal("LogoutResponse for another request was accepted")
	}
	b, id, relay = start()
	res, body = viaPOST(b, answer(id, "http://evil.test", saml.StatusSuccess), relay)
	if outcome("wrong issuer", res, body) {
		t.Fatal("LogoutResponse from another issuer was accepted")
	}
	b, id, relay = start()
	res, body = viaPOST(b, answer(id, spEntity, saml.StatusResponder), relay)
	if outcome("failure status", res, body) {
		t.Fatal("failed LogoutResponse counted as signed out")
	}
	// An answer can't be replayed once the logout finished.
	res, body = viaPOST(b, answer(id, spEntity, saml.StatusSuccess), relay)
	if res.StatusCode != 200 || strings.Contains(body, spEntity) {
		// Spec: saml / Stray or replayed answer
		t.Fatalf("replayed LogoutResponse: %d\n%s", res.StatusCode, body)
	}
}

// SP-initiated logout where another SP fails to confirm: the initiator is
// told PartialLogout. With an OIDC post_logout_redirect_uri, the browser
// ends up there after the SAML round trips.
func TestSLOPartialLogoutAndFinalRedirect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.updateSP(spEntity, func(sp *store.ServiceProvider) { sp.SLOURL = "http://sp.test/slo" })
	const sp2 = "http://sp2.test/metadata"
	e.srv.store.PutSP(&store.ServiceProvider{EntityID: sp2, ACSURLs: []string{"http://sp2.test/acs"},
		NameIDFormat: saml.NameIDEmail, MFA: store.MFAOptional, SLOURL: "http://sp2.test/slo", SLOBinding: "redirect"}, "", true)
	login := func() *browser {
		t.Helper()
		b, _ := e.signIn("alice", "alice-pass")
		for _, sp := range []string{spEntity, sp2} {
			b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(sp)))
		}
		return b
	}
	// next reads the LogoutRequest the IdP redirected the browser to.
	next := func(res *http.Response, host string) (id, relay string) {
		t.Helper()
		loc, _ := url.Parse(res.Header.Get("Location"))
		if res.StatusCode != http.StatusSeeOther || loc.Host != host || loc.Query().Get("SAMLRequest") == "" {
			t.Fatalf("expected a LogoutRequest to %s, got %d %s", host, res.StatusCode, loc)
		}
		data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
		lr, err := saml.ParseLogoutRequest(data)
		if err != nil {
			t.Fatal(err)
		}
		return lr.ID, loc.Query().Get("RelayState")
	}
	reply := func(b *browser, issuer, id, relay, status string) *http.Response {
		xml := saml.BuildLogoutResponse(issuer, e.ts.URL+"/saml/slo", id, status, "", time.Now()).Canonical()
		res, _ := b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(xml)}, "RelayState": {relay}}.Encode())
		return res
	}

	// sp.test starts; sp2 refuses.
	b := login()
	lr := `<samlp:LogoutRequest ` + samlNS + ` ID="_init" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>` + spEntity +
		`</saml:Issuer><saml:NameID>alice@x.test</saml:NameID></samlp:LogoutRequest>`
	res, _ := b.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}, "RelayState": {"init-relay"}}.Encode())
	id, relay := next(res, "sp2.test")
	res = reply(b, sp2, id, relay, saml.StatusResponder)
	loc, _ := url.Parse(res.Header.Get("Location"))
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	final, err := saml.ParseLogoutResponse(data)
	if err != nil || loc.Host != "sp.test" || loc.Query().Get("RelayState") != "init-relay" || final.InResponseTo != "_init" ||
		final.Status.Code.Value != saml.StatusSuccess || !strings.Contains(string(data), saml.StatusPartialLogout) {
		// Spec: saml / Another provider refuses
		t.Fatalf("final LogoutResponse to the initiator: %s %+v %v\n%s", loc, final, err, data)
	}
	// When every SP confirms there is no PartialLogout.
	b = login()
	res, _ = b.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}}.Encode())
	id, relay = next(res, "sp2.test")
	res = reply(b, sp2, id, relay, saml.StatusSuccess)
	loc, _ = url.Parse(res.Header.Get("Location"))
	data, _ = saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	if strings.Contains(string(data), saml.StatusPartialLogout) || !strings.Contains(string(data), saml.StatusSuccess) {
		// Spec: saml / Every provider confirms
		t.Fatalf("full logout reported as partial: %s", data)
	}

	// OIDC logout with a post_logout_redirect_uri: both SPs are visited
	// first, then the browser returns to the client.
	b = login()
	res, _ = b.signOut("/logout?" + url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {"http://app.test/"}, "state": {"done"}}.Encode())
	id, relay = next(res, "sp.test")
	if b.holdsSession() {
		t.Fatal("session still alive while SLO is in progress")
	}
	res = reply(b, spEntity, id, relay, saml.StatusSuccess)
	id, relay2 := next(res, "sp2.test")
	if relay2 != relay {
		t.Fatalf("RelayState changed between SPs: %q %q", relay, relay2)
	}
	res = reply(b, sp2, id, relay2, saml.StatusSuccess)
	// Spec: saml / OIDC logout with SAML providers
	wantRedirect(t, "after SLO", res, "http://app.test/?state=done")
}
