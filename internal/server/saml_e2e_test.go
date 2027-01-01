package server

import (
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"html"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

func spKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, _ := newRSAKey()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func deflateB64(s string) string {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write([]byte(s))
	w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// samlPost extracts the auto-submitted SAML form from a page.
func samlPost(t *testing.T, body string) (action string, fields map[string]string) {
	t.Helper()
	m := regexp.MustCompile(`<form method="post" action="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no POST form in:\n%s", body)
	}
	fields = map[string]string{}
	for _, f := range regexp.MustCompile(`name="(SAML\w+|RelayState)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		fields[f[1]] = html.UnescapeString(f[2])
	}
	return html.UnescapeString(m[1]), fields
}

func b64x(t *testing.T, s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSAMLEncryptedAssertions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	b := e.browser()
	_, body := b.follow(b.get("/login"))
	b.follow(b.password(body, "alice", "alice-pass"))

	// Spec: saml / Every combination
	for _, method := range []string{saml.EncAES256GCM, saml.EncAES128GCM, saml.EncAES256CBC, saml.EncAES128CBC} {
		for _, transport := range []string{saml.KeyRSAOAEPMGF1P, saml.KeyRSAOAEP11} {
			sp := &store.ServiceProvider{EntityID: "http://enc.test/metadata", ACSURLs: []string{"http://enc.test/acs"},
				NameIDFormat: saml.NameIDEmail, MFA: store.MFAOptional, EncryptAssertions: true,
				EncryptionCertificate: spCert, EncryptionMethod: method, KeyTransport: transport, SignResponse: true}
			_ = e.srv.store.DeleteSP(sp.EntityID)
			if err := e.srv.store.PutSP(sp, "", true); err != nil {
				t.Fatal(err)
			}
			_, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(sp.EntityID)))
			_, f := samlPost(t, body)
			resp := b64x(t, f["SAMLResponse"])
			// Spec: saml / Encrypted assertion
			if strings.Contains(resp, "<saml:Assertion") || !strings.Contains(resp, "<saml:EncryptedAssertion") {
				t.Fatalf("%s: assertion not encrypted", method)
			}
			if !strings.Contains(resp, `Algorithm="`+method+`"`) || !strings.Contains(resp, `Algorithm="`+transport+`"`) {
				t.Fatalf("algorithms not declared: %s", resp)
			}
			cvs := regexp.MustCompile(`<xenc:CipherValue>([^<]+)</xenc:CipherValue>`).FindAllStringSubmatch(resp, -1)
			if len(cvs) != 2 {
				t.Fatalf("want 2 CipherValues, got %d", len(cvs))
			}
			encKey, _ := base64.StdEncoding.DecodeString(cvs[0][1])
			data, _ := base64.StdEncoding.DecodeString(cvs[1][1])
			plain, err := saml.DecryptAssertion(method, transport, encKey, data, spKey)
			if err != nil {
				t.Fatalf("%s/%s: %v", method, transport, err)
			}
			a := string(plain)
			if !strings.HasPrefix(a, `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`) ||
				!strings.Contains(a, ">alice@x.test</saml:NameID>") || !strings.Contains(a, "<ds:SignatureValue>") {
				t.Fatalf("decrypted assertion unexpected: %.200s", a)
			}
			if out := os.Getenv("SAML_ENC_OUT"); out != "" && method == saml.EncAES256GCM && transport == saml.KeyRSAOAEPMGF1P {
				os.WriteFile(out+"/resp.xml", []byte(resp), 0o644)
				kb, _ := x509.MarshalPKCS8PrivateKey(spKey)
				os.WriteFile(out+"/sp.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
			}
		}
	}
}

func TestSAMLSingleLogout(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	idpCert, _ := x509.ParseCertificate(e.srv.keys().current.certDER)
	// Two SPs with SLO: sp.test uses Redirect, sp2.test uses POST.
	sp1, _ := e.srv.store.SP("http://sp.test/metadata")
	sp1.SLOURL, sp1.SLOBinding = "http://sp.test/slo", "redirect"
	e.srv.store.PutSP(sp1, sp1.EntityID, false)
	e.srv.store.PutSP(&store.ServiceProvider{EntityID: "http://sp2.test/metadata", ACSURLs: []string{"http://sp2.test/acs"},
		NameIDFormat: saml.NameIDPersistent, MFA: store.MFAOptional, SLOURL: "http://sp2.test/slo", SLOBinding: "post"}, "", true)
	// A third SP without SLO is skipped.
	e.srv.store.PutSP(&store.ServiceProvider{EntityID: "http://noslo.test", ACSURLs: []string{"http://noslo.test/acs"},
		NameIDFormat: saml.NameIDEmail, MFA: store.MFAOptional}, "", true)

	b := e.browser()
	_, body := b.follow(b.get("/login"))
	b.follow(b.password(body, "alice", "alice-pass"))
	sessionIndex := ""
	for _, sp := range []string{"http://sp.test/metadata", "http://sp2.test/metadata", "http://noslo.test"} {
		_, body := b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(sp)))
		_, f := samlPost(t, body)
		sessionIndex = regexp.MustCompile(`SessionIndex="([^"]+)"`).FindStringSubmatch(b64x(t, f["SAMLResponse"]))[1]
	}
	alice, _ := e.srv.store.UserByUsername("alice")

	// 1. sp.test starts logout (HTTP-Redirect, unsigned).
	lr := `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lr1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>http://sp.test/metadata</saml:Issuer><saml:NameID>alice@x.test</saml:NameID><samlp:SessionIndex>` + sessionIndex + `</samlp:SessionIndex></samlp:LogoutRequest>`
	res, body := b.get("/saml/slo?" + url.Values{"SAMLRequest": {deflateB64(lr)}, "RelayState": {"sp1-relay"}}.Encode())

	// 2. IdP sends a signed LogoutRequest to sp2 via HTTP-POST (sp2's binding).
	action, f := samlPost(t, body)
	// Spec: saml / Logout started by one of several providers
	if action != "http://sp2.test/slo" {
		t.Fatalf("expected POST to sp2, got %d %s", res.StatusCode, action)
	}
	req2, err := saml.ParseLogoutRequest([]byte(b64x(t, f["SAMLRequest"])))
	if err != nil {
		t.Fatal(err)
	}
	if req2.NameID.Value != alice.ID || len(req2.SessionIndexes) != 1 || req2.SessionIndexes[0] != sessionIndex {
		t.Fatalf("bad LogoutRequest to sp2: %+v", req2)
	}
	if !strings.Contains(b64x(t, f["SAMLRequest"]), "<ds:SignatureValue>") {
		// Spec: saml / Message signing per binding
		t.Fatal("POST LogoutRequest not signed")
	}

	// 3. sp2 answers (POST binding) -> IdP finishes and answers sp1 via Redirect.
	lresp := `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r2" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="` + req2.ID + `"><saml:Issuer>http://sp2.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`
	res, _ = b.post("/saml/slo", url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(lresp))}, "RelayState": {f["RelayState"]}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected redirect back to sp1, got %d", res.StatusCode)
	}
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Host != "sp.test" || loc.Query().Get("RelayState") != "sp1-relay" {
		t.Fatalf("bad final redirect %s", loc)
	}
	if signed, err := saml.VerifyRedirectSignature(loc.RawQuery, idpCert); !signed || err != nil {
		// Spec: saml / Message signing per binding
		t.Fatalf("LogoutResponse redirect signature: signed=%v err=%v", signed, err)
	}
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLResponse"))
	final, err := saml.ParseLogoutResponse(data)
	if err != nil || final.InResponseTo != "_lr1" || final.Status.Code.Value != saml.StatusSuccess {
		t.Fatalf("final LogoutResponse %+v %v", final, err)
	}
	// Session is gone.
	if res, _ := b.get("/account"); res.StatusCode != http.StatusSeeOther {
		// Spec: saml / Session ended and answered
		t.Fatalf("still signed in after SLO: %d", res.StatusCode)
	}
}

func TestIdPInitiatedLogoutPropagates(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sp1, _ := e.srv.store.SP("http://sp.test/metadata")
	sp1.SLOURL = "http://sp.test/slo"
	e.srv.store.PutSP(sp1, sp1.EntityID, false)

	b := e.browser()
	_, body := b.follow(b.get("/login"))
	b.follow(b.password(body, "alice", "alice-pass"))
	b.follow(b.get("/saml/idp-init?sp=" + url.QueryEscape(sp1.EntityID)))

	res, _ := b.signOutPost(nil)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if loc.Host != "sp.test" || loc.Query().Get("SAMLRequest") == "" {
		t.Fatalf("logout did not go to SP: %d %s", res.StatusCode, loc)
	}
	data, _ := saml.DecodeRedirect(loc.Query().Get("SAMLRequest"))
	req, _ := saml.ParseLogoutRequest(data)
	// SP answers with a failure status: logout still completes, reported as not confirmed.
	lresp := `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" InResponseTo="` + req.ID + `"><saml:Issuer>http://sp.test/metadata</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/></samlp:Status></samlp:LogoutResponse>`
	res, body = b.get("/saml/slo?" + url.Values{"SAMLResponse": {deflateB64(lresp)}, "RelayState": {loc.Query().Get("RelayState")}}.Encode())
	// Spec: saml / Not confirmed, started at the identity provider
	if res.StatusCode != 200 || !strings.Contains(body, "Not confirmed") || !strings.Contains(body, "http://sp.test/metadata") {
		t.Fatalf("logged-out page: %d %s", res.StatusCode, body)
	}
	// Metadata advertises SLO.
	_, md := b.get("/saml/metadata")
	if !strings.Contains(md, `SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="`+e.ts.URL+`/saml/slo"`) {
		t.Fatal("metadata lacks SLO endpoint")
	}
}

func signedAuthnRequest(t *testing.T, key *rsa.PrivateKey, certPEM string, mutate func(*saml.Node)) string {
	t.Helper()
	blk, _ := pem.Decode([]byte(certPEM))
	n := saml.El("samlp:AuthnRequest", "ID", "_post1", "Version", "2.0", "IssueInstant", saml.Instant(time.Now()),
		"AssertionConsumerServiceURL", "http://sp.test/acs").Add(saml.El("saml:Issuer").T("http://sp.test/metadata"))
	if key != nil {
		if err := saml.Sign(n, key, blk.Bytes); err != nil {
			t.Fatal(err)
		}
	}
	if mutate != nil {
		mutate(n)
	}
	return base64.StdEncoding.EncodeToString([]byte(n.Canonical()))
}

func TestSAMLPostBindingSignatures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spKey, spCert := spKeyPair(t)
	sp, _ := e.srv.store.SP("http://sp.test/metadata")
	sp.Certificate, sp.RequireSignedRequests = spCert, true
	e.srv.store.PutSP(sp, sp.EntityID, false)
	b := e.browser()

	// Unsigned request is refused when signatures are required.
	res, body := b.post("/saml/sso", url.Values{"SAMLRequest": {signedAuthnRequest(t, nil, spCert, nil)}})
	// Spec: saml / Unsigned POST request when required
	if res.StatusCode != 400 || !strings.Contains(body, "Unsigned") {
		t.Fatalf("unsigned POST: %d", res.StatusCode)
	}
	// Signed request is accepted.
	res, _ = b.post("/saml/sso", url.Values{"SAMLRequest": {signedAuthnRequest(t, spKey, spCert, nil)}})
	// Spec: saml / Valid signature
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/saml/resume") {
		t.Fatalf("signed POST rejected: %d", res.StatusCode)
	}
	// Changing a signed attribute breaks it.
	res, body = b.post("/saml/sso", url.Values{"SAMLRequest": {signedAuthnRequest(t, spKey, spCert, func(n *saml.Node) {
		n.Attrs = append(n.Attrs, saml.Attr{Name: "ForceAuthn", Value: "true"})
	})}})
	// Spec: saml / Signed content changed
	if res.StatusCode != 400 || !strings.Contains(body, "digest mismatch") {
		t.Fatalf("tampered POST: %d %s", res.StatusCode, body)
	}
	// Spec: saml / Signed by another key
	// Signed by a different key.
	otherKey, _ := spKeyPair(t)
	res, _ = b.post("/saml/sso", url.Values{"SAMLRequest": {signedAuthnRequest(t, otherKey, spCert, nil)}})
	if res.StatusCode != 400 {
		t.Fatalf("wrong-key POST: %d", res.StatusCode)
	}

	// Signed LogoutRequest over POST is verified too.
	blk, _ := pem.Decode([]byte(spCert))
	lr := saml.BuildLogoutRequest("http://sp.test/metadata", e.ts.URL+"/saml/slo", "alice@x.test", saml.NameIDEmail, "_none", time.Now())
	saml.Sign(lr, spKey, blk.Bytes)
	sp.SLOURL = "http://sp.test/slo"
	e.srv.store.PutSP(sp, sp.EntityID, false)
	res, _ = b.post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(lr.Canonical()))}})
	// Spec: saml / Valid signature
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "http://sp.test/slo?SAMLResponse=") {
		t.Fatalf("signed LogoutRequest: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	for _, c := range lr.Children {
		if c.Name == "saml:NameID" {
			c.Text = "mallory@x.test"
		}
	}
	res, _ = b.post("/saml/slo", url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte(lr.Canonical()))}})
	if res.StatusCode != 400 {
		t.Fatalf("tampered LogoutRequest: %d", res.StatusCode)
	}
}

func TestSAMLRedirectBindingECDSA(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ec-sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &ecKey.PublicKey, ecKey)
	sp, _ := e.srv.store.SP("http://sp.test/metadata")
	sp.Certificate = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	sp.RequireSignedRequests = true
	e.srv.store.PutSP(sp, sp.EntityID, false)

	req := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>http://sp.test/metadata</saml:Issuer></samlp:AuthnRequest>`
	q := "SAMLRequest=" + url.QueryEscape(deflateB64(req)) + "&SigAlg=" + url.QueryEscape(saml.AlgECDSASHA256)
	d := sha256.Sum256([]byte(q))
	r, s, _ := ecdsa.Sign(rand.Reader, ecKey, d[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	b := e.browser()
	res, body := b.get("/saml/sso?" + q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig)))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("ECDSA redirect signature rejected: %d %s", res.StatusCode, body)
	}
	sig[5] ^= 1
	res, _ = b.get("/saml/sso?" + q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig)))
	if res.StatusCode != 400 {
		t.Fatalf("bad ECDSA signature accepted: %d", res.StatusCode)
	}
}
