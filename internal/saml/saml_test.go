package saml

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, der
}

func TestCanonicalNamespaces(t *testing.T) {
	r := El("samlp:Response", "Version", "2.0", "ID", "_1").Add(El("saml:Issuer").T("a&b"), El("saml:Assertion", "ID", "_2").Add(El("saml:Issuer").T("x")))
	got := r.Canonical()
	want := `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">a&amp;b</saml:Issuer><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_2"><saml:Issuer>x</saml:Issuer></saml:Assertion></samlp:Response>`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

// TestSignatureSelfConsistent re-derives the digest and signature from the
// emitted XML the way a verifier would for our (already canonical) output.
func TestSignatureSelfConsistent(t *testing.T) {
	k, der := testKey(t)
	xmlStr, err := BuildResponse(ResponseParams{Issuer: "http://idp", Destination: "http://sp/acs", Audience: "http://sp",
		InResponseTo: "_req", NameID: "a@b.c", NameIDFormat: NameIDEmail, SessionIndex: "s1", AuthnInstant: time.Now(),
		AuthnContext: ACPasswordProtected, SignAssertion: true, SignResponse: true,
		Attributes: []Attribute{{"groups", []string{"a", "b"}}}}, k, der)
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("SAML_OUT") != "" {
		os.WriteFile(os.Getenv("SAML_OUT"), []byte(xmlStr), 0o644)
	}
	// Assertion signature.
	a := xmlStr[strings.Index(xmlStr, "<saml:Assertion"):]
	a = a[:strings.Index(a, "</saml:Assertion>")+len("</saml:Assertion>")]
	sigRe := regexp.MustCompile(`<ds:Signature xmlns:ds="[^"]+">.*?</ds:Signature>`)
	sig := sigRe.FindString(a)
	stripped := strings.Replace(a, sig, "", 1)
	d := sha256.Sum256([]byte(stripped))
	if !strings.Contains(sig, base64.StdEncoding.EncodeToString(d[:])) {
		t.Fatal("assertion digest mismatch")
	}
	si := regexp.MustCompile(`<ds:SignedInfo>.*</ds:SignedInfo>`).FindString(sig)
	si = strings.Replace(si, "<ds:SignedInfo>", `<ds:SignedInfo xmlns:ds="`+NSDSig+`">`, 1)
	sv := regexp.MustCompile(`<ds:SignatureValue>([^<]+)</ds:SignatureValue>`).FindStringSubmatch(sig)[1]
	raw, _ := base64.StdEncoding.DecodeString(sv)
	h := sha256.Sum256([]byte(si))
	if err := rsa.VerifyPKCS1v15(&k.PublicKey, crypto.SHA256, h[:], raw); err != nil {
		t.Fatal("assertion SignedInfo signature invalid")
	}
}
