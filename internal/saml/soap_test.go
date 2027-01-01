package saml

import (
	"encoding/xml"
	"errors"
	"strings"
	"testing"
	"time"
)

const soapEnvOpen = `<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/">`

// signedLogoutRequest builds a LogoutRequest signed with identity i.
func signedLogoutRequest(t *testing.T, i int, nameID string) *Node {
	t.Helper()
	n := BuildLogoutRequest("http://sp.test/metadata", "http://idp.test/saml/slo/soap", nameID, NameIDEmail, "_idx1", time.Now())
	if err := Sign(n, rsaID(t, i).key, rsaID(t, i).der); err != nil {
		t.Fatal(err)
	}
	return n
}

// idOf returns the first ID="..." attribute of an element.
func idOf(xml string) string {
	_, rest, _ := strings.Cut(xml, ` ID="`)
	v, _, _ := strings.Cut(rest, `"`)
	return ` ID="` + v + `"`
}

// soapWrap puts body (and an optional header) in a SOAP 1.1 envelope by hand.
func soapWrap(header, body string) string {
	h := ""
	if header != "" {
		h = `<soap-env:Header>` + header + `</soap-env:Header>`
	}
	return soapEnvOpen + h + `<soap-env:Body>` + body + `</soap-env:Body></soap-env:Envelope>`
}

// Spec: saml / Session ended over SOAP
func TestSOAPEnvelopeAroundSignedRequest(t *testing.T) {
	n := signedLogoutRequest(t, 0, "alice@x.test")
	env := SOAPEnvelope(n)
	// The envelope only adds ancestors: the signed element's bytes are
	// unchanged, so its exc-c14n signature still holds.
	if want := soapWrap("", n.Canonical()); env != want {
		t.Fatalf("envelope:\n%s\nwant\n%s", env, want)
	}
	m, err := ParseSOAP([]byte(env))
	if err != nil {
		t.Fatal(err)
	}
	if ns, local := m.body.uri(), m.body.local; ns != NSProtocol || local != "LogoutRequest" {
		t.Fatalf("body element {%s}%s", ns, local)
	}
	if err := m.VerifySignature(rsaID(t, 0).cert); err != nil {
		t.Fatalf("signature inside the envelope: %v", err)
	}
	r, err := m.LogoutRequest()
	if err != nil || r.ID != n.Attr("ID") || r.Issuer != "http://sp.test/metadata" || r.NameID.Value != "alice@x.test" ||
		len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != "_idx1" {
		t.Fatalf("LogoutRequest %+v %v", r, err)
	}
	if _, err := m.LogoutResponse(); err == nil {
		t.Fatal("a LogoutRequest body read as a LogoutResponse")
	}

	// The same for a LogoutResponse. Over SOAP it is answered in the HTTP
	// response, so it has no Destination.
	resp := BuildLogoutResponse("http://idp.test", "", "_req", StatusSuccess, StatusPartialLogout, time.Now())
	if strings.Contains(resp.Canonical(), "Destination") {
		t.Fatalf("empty Destination rendered: %s", resp.Canonical())
	}
	if err := Sign(resp, rsaID(t, 0).key, rsaID(t, 0).der); err != nil {
		t.Fatal(err)
	}
	m, err = ParseSOAP([]byte(SOAPEnvelope(resp)))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(rsaID(t, 0).cert); err != nil {
		t.Fatal(err)
	}
	lr, err := m.LogoutResponse()
	if err != nil || lr.InResponseTo != "_req" || lr.Issuer != "http://idp.test" || lr.Status.Code.Value != StatusSuccess ||
		lr.Status.Code.Second != StatusPartialLogout {
		t.Fatalf("LogoutResponse %+v %v", lr, err)
	}
}

func TestSOAPFault(t *testing.T) {
	f := SOAPFault("Client", "Send <one> LogoutRequest & retry")
	if !strings.HasPrefix(f, soapEnvOpen+`<soap-env:Body><soap-env:Fault><faultcode>soap-env:Client</faultcode><faultstring>Send &lt;one&gt; LogoutRequest &amp; retry</faultstring>`) {
		t.Fatalf("fault: %s", f)
	}
	m, err := ParseSOAP([]byte(f))
	if err != nil {
		t.Fatal(err)
	}
	if ns, local := m.body.uri(), m.body.local; ns != NSSOAP11 || local != "Fault" {
		t.Fatalf("body {%s}%s", ns, local)
	}
	if code, msg := m.Fault(); code != "Client" || msg != "Send <one> LogoutRequest & retry" {
		t.Fatalf("fault %q %q", code, msg)
	}
	if _, err := m.LogoutResponse(); err == nil {
		t.Fatal("a Fault read as a LogoutResponse")
	}
}

// Spec: saml / Not a SOAP envelope
// Spec: saml / DTD in a SOAP message
// Spec: saml / Header that must be understood
func TestParseSOAPErrors(t *testing.T) {
	lr := signedLogoutRequest(t, 0, "alice@x.test").Canonical()
	other := signedLogoutRequest(t, 0, "bob@x.test").Canonical()
	for _, tc := range []struct{ name, doc, want string }{
		{"not XML", "hello", "saml:"},
		{"bare LogoutRequest", lr, "not a SOAP 1.1 Envelope"},
		{"SOAP 1.2", strings.ReplaceAll(soapWrap("", lr), "http://schemas.xmlsoap.org/soap/envelope/", "http://www.w3.org/2003/05/soap-envelope"), "not a SOAP 1.1 Envelope"},
		{"no Body", soapEnvOpen + `</soap-env:Envelope>`, "exactly one Body"},
		{"two Bodies", soapEnvOpen + `<soap-env:Body>` + lr + `</soap-env:Body><soap-env:Body>` + other + `</soap-env:Body></soap-env:Envelope>`, "exactly one Body"},
		{"two Headers", soapEnvOpen + `<soap-env:Header/><soap-env:Header/><soap-env:Body>` + lr + `</soap-env:Body></soap-env:Envelope>`, "more than one Header"},
		{"empty Body", soapWrap("", ""), "exactly one element"},
		{"two Body children", soapWrap("", lr+other), "exactly one element"},
		{"text in Body", soapWrap("", "text"+lr), "text"},
		{"DTD", `<!DOCTYPE x [<!ENTITY e "x">]>` + soapWrap("", lr), "DTD"},
		{"duplicate ID across Header and Body", soapWrap(lr, strings.Replace(other, idOf(other), idOf(lr), 1)), "appears 2 times"},
	} {
		_, err := ParseSOAP([]byte(tc.doc))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", tc.name, err, tc.want)
		}
		if errors.Is(err, ErrMustUnderstand) {
			t.Errorf("%s: reported as MustUnderstand", tc.name)
		}
	}
	for _, v := range []string{"1", "true", " 1 "} {
		doc := soapWrap(`<x:Security xmlns:x="urn:x-sec" soap-env:mustUnderstand="`+v+`"/>`, lr)
		if _, err := ParseSOAP([]byte(doc)); !errors.Is(err, ErrMustUnderstand) {
			t.Errorf("mustUnderstand=%q: %v", v, err)
		}
	}
	// A Header entry that need not be understood is ignored, and so is an
	// unprefixed mustUnderstand attribute (it is not the SOAP one).
	for _, h := range []string{
		`<x:Trace xmlns:x="urn:x-trace">hop</x:Trace>`,
		`<x:Trace xmlns:x="urn:x-trace" soap-env:mustUnderstand="0"/>`,
		`<x:Trace xmlns:x="urn:x-trace" mustUnderstand="1"/>`,
	} {
		m, err := ParseSOAP([]byte(soapWrap(h, lr)))
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		if local := m.body.local; local != "LogoutRequest" {
			t.Fatalf("%s: body %s", h, local)
		}
	}
}

// Spec: saml / SOAP request signed by another key
func TestSOAPSignatureOtherKey(t *testing.T) {
	// Signed by identity 1, which puts its own certificate in KeyInfo; the
	// configured certificate is identity 0's.
	m, err := ParseSOAP([]byte(SOAPEnvelope(signedLogoutRequest(t, 1, "alice@x.test"))))
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, m.VerifySignature(rsaID(t, 0).cert), "invalid signature")
	if err := m.VerifySignature(rsaID(t, 1).cert); err != nil {
		t.Fatalf("sanity: %v", err)
	}
	// Unsigned is reported as such, with or without a certificate.
	unsigned := BuildLogoutRequest("http://sp.test/metadata", "", "alice@x.test", NameIDEmail, "", time.Now())
	m, err = ParseSOAP([]byte(SOAPEnvelope(unsigned)))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(nil); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("unsigned: %v", err)
	}
	if r, err := m.LogoutRequest(); err != nil || r.NameID.Value != "alice@x.test" {
		t.Fatalf("unsigned request: %+v %v", r, err)
	}
}

// Spec: saml / Signature wrapping in a SOAP envelope
func TestSOAPSignatureWrapping(t *testing.T) {
	cert := rsaID(t, 0).cert
	signed := signedLogoutRequest(t, 0, "alice@x.test").Canonical()
	// An unsigned request for bob with the signed one's ID.
	bob := BuildLogoutRequest("http://sp.test/metadata", "", "bob@x.test", NameIDEmail, "", time.Now()).Canonical()
	bob = strings.Replace(bob, idOf(bob), idOf(signed), 1)

	// The signed request in the Header, the forged one in the Body.
	if _, err := ParseSOAP([]byte(soapWrap(signed, bob))); err == nil || !strings.Contains(err.Error(), "appears 2 times") {
		t.Fatalf("signed copy in the Header: %v", err)
	}
	// The signed request nested inside the forged one's Extensions.
	nested := strings.Replace(bob, "</samlp:LogoutRequest>", "<samlp:Extensions>"+signed+"</samlp:Extensions></samlp:LogoutRequest>", 1)
	if _, err := ParseSOAP([]byte(soapWrap("", nested))); err == nil || !strings.Contains(err.Error(), "appears 2 times") {
		t.Fatalf("signed copy nested in the Body: %v", err)
	}
	// With a different ID, the forged Body element is simply unsigned: the
	// Header copy's signature does not count for it.
	bob2 := BuildLogoutRequest("http://sp.test/metadata", "", "bob@x.test", NameIDEmail, "", time.Now()).Canonical()
	m, err := ParseSOAP([]byte(soapWrap(signed, bob2)))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(cert); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("Header signature counted for the Body: %v", err)
	}
	// A Body element whose Signature references another element's ID.
	sig := between(signed, "<ds:Signature ", "</ds:Signature>")
	elsewhere := strings.Replace(bob2, "</saml:Issuer>", "</saml:Issuer>"+sig, 1)
	m, err = ParseSOAP([]byte(soapWrap(signed, elsewhere)))
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, m.VerifySignature(cert), "not the message root")

	// What is read is what was verified: the Body's element, not the
	// Header's.
	m, err = ParseSOAP([]byte(soapWrap(bob2, signed)))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(cert); err != nil {
		t.Fatal(err)
	}
	if r, err := m.LogoutRequest(); err != nil || r.NameID.Value != "alice@x.test" {
		t.Fatalf("read %+v %v", r, err)
	}
	// Tampering with the Body element breaks its signature.
	tampered := strings.Replace(signed, ">alice@x.test<", ">bob@x.test<", 1)
	m, err = ParseSOAP([]byte(soapWrap("", tampered)))
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, m.VerifySignature(cert), "digest mismatch")
}

// Namespaces declared on the Envelope are in scope for the Body's element:
// it is read and verified with them.
func TestSOAPEnvelopeNamespaces(t *testing.T) {
	n := signedLogoutRequest(t, 0, "alice@x.test")
	doc := `<S:Envelope xmlns:S="` + NSSOAP11 + `" xmlns:samlp="` + NSProtocol + `" xmlns:saml="` + NSAssertion + `" xmlns:xs="urn:x-unused">` +
		"\n <S:Body>\n  " + n.Canonical() + "\n </S:Body>\n</S:Envelope>"
	m, err := ParseSOAP([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(rsaID(t, 0).cert); err != nil {
		t.Fatal(err)
	}
	// The request's own declarations removed: they now come from the
	// Envelope, and exc-c14n renders them on the element all the same.
	bare := strings.Replace(n.Canonical(), ` xmlns:samlp="`+NSProtocol+`"`, "", 1)
	bare = strings.ReplaceAll(bare, ` xmlns:saml="`+NSAssertion+`"`, "")
	m, err = ParseSOAP([]byte(strings.Replace(doc, n.Canonical(), bare, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.VerifySignature(rsaID(t, 0).cert); err != nil {
		t.Fatalf("namespaces from the Envelope: %v", err)
	}
	if r, err := m.LogoutRequest(); err != nil || r.NameID.Value != "alice@x.test" {
		t.Fatalf("read %+v %v", r, err)
	}
}

// Spec: saml / SOAP endpoint in metadata
// Spec: saml / No logout URL (SOAP logout)
func TestIdPMetadataSOAPEndpoint(t *testing.T) {
	id := rsaID(t, 0)
	x := IdPMetadataFull("idp", "https://idp.test/saml/sso", "https://idp.test/saml/slo", "https://idp.test/saml/slo/soap", nil, id.der)
	var md parsedIdPMetadata
	if err := xml.Unmarshal([]byte(x), &md); err != nil {
		t.Fatal(err)
	}
	want := [][2]string{{BindingRedirect, "https://idp.test/saml/slo"}, {BindingPOST, "https://idp.test/saml/slo"}, {BindingSOAP, "https://idp.test/saml/slo/soap"}}
	if len(md.IDP.SLO) != len(want) {
		t.Fatalf("SLO services: %+v", md.IDP.SLO)
	}
	for i, w := range want {
		if md.IDP.SLO[i].Binding != w[0] || md.IDP.SLO[i].Location != w[1] {
			t.Errorf("SLO[%d]: %+v, want %v", i, md.IDP.SLO[i], w)
		}
	}
	if BindingSOAP != "urn:oasis:names:tc:SAML:2.0:bindings:SOAP" {
		t.Fatal(BindingSOAP)
	}
	// Without a front-channel logout URL there is no logout service at all.
	x = IdPMetadataFull("idp", "https://idp.test/saml/sso", "", "https://idp.test/saml/slo/soap", nil, id.der)
	if strings.Contains(x, "SingleLogoutService") {
		t.Fatalf("logout service without a logout URL: %s", x)
	}
	// IdPMetadata keeps its two entries.
	if IdPMetadataFull("idp", "s", "l", "", nil, id.der) != IdPMetadata("idp", "s", "l", id.der) {
		t.Fatal("IdPMetadata changed")
	}
}

// Spec: saml / SOAP-only logout endpoint
// Spec: saml / Front-channel and SOAP endpoints
func TestParseSPMetadataSOAP(t *testing.T) {
	soapSLO := `<md:SingleLogoutService Binding="` + BindingSOAP + `" Location="https://sp.test/slo/soap"/>`
	md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, soapSLO+acsPOST)))
	if err != nil {
		t.Fatal(err)
	}
	if md.SLOSOAPURL != "https://sp.test/slo/soap" || md.SLOURL != "" || md.SLOBinding != "" {
		t.Fatalf("SOAP only: %+v", md)
	}
	for _, front := range []string{BindingRedirect, BindingPOST} {
		md, err = ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``,
			soapSLO+`<md:SingleLogoutService Binding="`+front+`" Location="https://sp.test/slo"/>`+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		if md.SLOSOAPURL != "" || md.SLOURL != "https://sp.test/slo" || md.SLOBinding != front {
			t.Fatalf("SOAP and %s: %+v", front, md)
		}
	}
	// A SOAP entry without a location is no endpoint.
	md, _ = ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, `<md:SingleLogoutService Binding="`+BindingSOAP+`" Location=""/>`+acsPOST)))
	if md.SLOSOAPURL != "" {
		t.Fatalf("empty location: %+v", md)
	}
}
