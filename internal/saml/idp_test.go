package saml

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNewIDAndInstant(t *testing.T) {
	seen := map[string]bool{}
	re := regexp.MustCompile(`^_[0-9a-f]{40}$`)
	for range 50 {
		id := NewID()
		if !re.MatchString(id) {
			t.Fatalf("NewID %q is not a valid XML ID of the expected shape", id)
		}
		if seen[id] {
			t.Fatalf("NewID repeated %q", id)
		}
		seen[id] = true
	}
	loc := time.FixedZone("x", 2*3600)
	if got := Instant(time.Date(2026, 3, 4, 5, 6, 7, 999, loc)); got != "2026-03-04T03:06:07Z" {
		t.Fatalf("Instant = %q", got)
	}
}

// ---- decoding ----

func TestDecodeRedirect(t *testing.T) {
	msg := []byte(`<samlp:AuthnRequest ID="_1"/>`)
	got, err := DecodeRedirect(b64(deflate(t, msg)))
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	_, err = DecodeRedirect("not base64!")
	wantErr(t, err, "not valid base64")
	// URL-safe base64 is not what the binding uses.
	_, err = DecodeRedirect(base64.URLEncoding.EncodeToString([]byte{0xfb, 0xff, 0xfe}))
	wantErr(t, err, "not valid base64")
	// Valid base64, but the bytes are plain XML rather than DEFLATE data.
	_, err = DecodeRedirect(b64(msg))
	wantErr(t, err, "not valid DEFLATE")
	// A truncated stream.
	full := deflate(t, bytes.Repeat([]byte("abcdefgh"), 100))
	_, err = DecodeRedirect(b64(full[:len(full)/2]))
	wantErr(t, err, "not valid DEFLATE")

	// Size limit: exactly MaxMessage is fine, one byte more is refused
	// (this also bounds decompression bombs).
	atLimit := bytes.Repeat([]byte("a"), MaxMessage)
	got, err = DecodeRedirect(b64(deflate(t, atLimit)))
	if err != nil || len(got) != MaxMessage {
		t.Fatalf("at limit: %d %v", len(got), err)
	}
	_, err = DecodeRedirect(b64(deflate(t, append(atLimit, 'a'))))
	wantErr(t, err, "too large")
	_, err = DecodeRedirect(b64(deflate(t, bytes.Repeat([]byte{0}, 50<<20))))
	wantErr(t, err, "too large")
}

func TestDecodePOST(t *testing.T) {
	msg := []byte(`<samlp:AuthnRequest ID="_1"/>`)
	got, err := DecodePOST("  \n" + b64(msg) + "\r\n ")
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("round trip: %q %v", got, err)
	}
	_, err = DecodePOST("%%%")
	wantErr(t, err, "not valid base64")
	atLimit := bytes.Repeat([]byte("a"), MaxMessage)
	if got, err = DecodePOST(b64(atLimit)); err != nil || len(got) != MaxMessage {
		t.Fatalf("at limit: %d %v", len(got), err)
	}
	_, err = DecodePOST(b64(append(atLimit, 'a')))
	wantErr(t, err, "too large")
}

// ---- AuthnRequest ----

const authnOpen = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" `

func TestParseAuthnRequest(t *testing.T) {
	full := `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + authnOpen +
		`ID="_req1" Version="2.0" IssueInstant="2026-01-02T03:04:05Z" Destination="https://idp/saml/sso" ` +
		`AssertionConsumerServiceURL="https://sp/acs" ProtocolBinding="` + BindingPOST + `" ForceAuthn="true" IsPassive="1">` +
		"\n  <saml:Issuer>\n    https://sp/metadata\n  </saml:Issuer>\n" +
		`  <samlp:NameIDPolicy Format="` + NameIDPersistent + `" AllowCreate="true"/>` +
		`  <samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef>` + ACPasswordProtected + `</saml:AuthnContextClassRef>` +
		`<saml:AuthnContextClassRef> ` + ACRefedsMFA + ` </saml:AuthnContextClassRef></samlp:RequestedAuthnContext>` +
		`</samlp:AuthnRequest>`
	r, err := ParseAuthnRequest([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "_req1" || r.Version != "2.0" || r.IssueInstant != "2026-01-02T03:04:05Z" || r.Destination != "https://idp/saml/sso" ||
		r.AssertionConsumerServiceURL != "https://sp/acs" || r.ProtocolBinding != BindingPOST {
		t.Fatalf("attributes: %+v", r)
	}
	if r.Issuer != "https://sp/metadata" {
		t.Fatalf("Issuer not trimmed: %q", r.Issuer)
	}
	if !r.ForceAuthn || !r.IsPassive {
		t.Fatalf("ForceAuthn=%v IsPassive=%v, want both true", r.ForceAuthn, r.IsPassive)
	}
	if r.NameIDPolicy == nil || r.NameIDPolicy.Format != NameIDPersistent || !r.NameIDPolicy.AllowCreate {
		t.Fatalf("NameIDPolicy: %+v", r.NameIDPolicy)
	}
	if r.RequestedAuthnContext == nil || r.RequestedAuthnContext.Comparison != "exact" || len(r.RequestedAuthnContext.ClassRefs) != 2 {
		t.Fatalf("RequestedAuthnContext: %+v", r.RequestedAuthnContext)
	}
	if !r.RequestsMFA() {
		t.Fatal("RequestsMFA false although the REFEDS MFA profile is requested")
	}
	if r.HasXMLSignature {
		t.Fatal("HasXMLSignature set on an unsigned request")
	}

	// A minimal request: everything optional is absent and false.
	minimal := authnOpen + `ID="_m" Version="2.0"><saml:Issuer>sp</saml:Issuer></samlp:AuthnRequest>`
	r, err = ParseAuthnRequest([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if r.ForceAuthn || r.IsPassive || r.NameIDPolicy != nil || r.RequestedAuthnContext != nil || r.RequestsMFA() || r.HasXMLSignature ||
		r.AssertionConsumerServiceURL != "" || r.ProtocolBinding != "" {
		t.Fatalf("minimal request: %+v", r)
	}
	// Explicit false values, default-namespace spelling.
	dflt := `<AuthnRequest xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="_d" Version="2.0" ForceAuthn="false" IsPassive="0">` +
		`<Issuer xmlns="urn:oasis:names:tc:SAML:2.0:assertion">sp</Issuer></AuthnRequest>`
	r, err = ParseAuthnRequest([]byte(dflt))
	if err != nil || r.ForceAuthn || r.IsPassive || r.Issuer != "sp" || r.ID != "_d" {
		t.Fatalf("default namespace: %+v %v", r, err)
	}

	// A signed request is flagged.
	rs := rsaID(t, 0)
	signed := sigDoc{}.build(t, rs.key)
	signed = strings.ReplaceAll(signed, "LogoutRequest", "AuthnRequest")
	r, err = ParseAuthnRequest([]byte(signed))
	if err != nil || !r.HasXMLSignature {
		t.Fatalf("signed request: %+v %v", r, err)
	}
}

func TestParseAuthnRequestErrors(t *testing.T) {
	issuer := `<saml:Issuer>sp</saml:Issuer>`
	cases := []struct{ name, xml, want string }{
		{"not_xml", `this is not XML`, "invalid AuthnRequest"},
		{"empty", ``, "invalid AuthnRequest"},
		{"truncated", authnOpen + `ID="_1" Version="2.0">` + issuer, "invalid AuthnRequest"},
		{"doctype", `<!DOCTYPE samlp:AuthnRequest [<!ELEMENT a ANY>]>` + authnOpen + `ID="_1" Version="2.0">` + issuer + `</samlp:AuthnRequest>`, "DTDs are not allowed"},
		{"entity", authnOpen + `ID="_1" Version="2.0"><!ENTITY x SYSTEM "file:///etc/passwd">` + issuer + `</samlp:AuthnRequest>`, "DTDs are not allowed"},
		{"entity_reference", authnOpen + `ID="_1" Version="2.0"><saml:Issuer>&xxe;</saml:Issuer></samlp:AuthnRequest>`, "invalid AuthnRequest"},
		{"wrong_root", `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0">` + issuer + `</samlp:LogoutRequest>`, "invalid AuthnRequest"},
		{"wrong_root_namespace", `<samlp:AuthnRequest xmlns:samlp="urn:other" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0">` + issuer + `</samlp:AuthnRequest>`, "invalid AuthnRequest"},
		{"no_namespace", `<AuthnRequest ID="_1" Version="2.0"><Issuer>sp</Issuer></AuthnRequest>`, "invalid AuthnRequest"},
		{"missing_id", authnOpen + `Version="2.0">` + issuer + `</samlp:AuthnRequest>`, "no ID"},
		{"empty_id", authnOpen + `ID="" Version="2.0">` + issuer + `</samlp:AuthnRequest>`, "no ID"},
		{"missing_version", authnOpen + `ID="_1">` + issuer + `</samlp:AuthnRequest>`, `unsupported version ""`},
		{"version_1_1", authnOpen + `ID="_1" Version="1.1">` + issuer + `</samlp:AuthnRequest>`, `unsupported version "1.1"`},
		{"missing_issuer", authnOpen + `ID="_1" Version="2.0"></samlp:AuthnRequest>`, "no Issuer"},
		{"blank_issuer", authnOpen + `ID="_1" Version="2.0"><saml:Issuer>  ` + "\n" + ` </saml:Issuer></samlp:AuthnRequest>`, "no Issuer"},
		{"issuer_wrong_namespace", authnOpen + `ID="_1" Version="2.0"><samlp:Issuer>sp</samlp:Issuer></samlp:AuthnRequest>`, "no Issuer"},
		{"bad_boolean", authnOpen + `ID="_1" Version="2.0" ForceAuthn="maybe">` + issuer + `</samlp:AuthnRequest>`, "invalid AuthnRequest"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseAuthnRequest([]byte(c.xml))
			wantErr(t, err, c.want)
			if r != nil {
				t.Fatalf("a request was returned together with an error: %+v", r)
			}
		})
	}
}

// Spec: saml / Recognised and unrecognised classes
func TestRequestsMFA(t *testing.T) {
	parse := func(refs ...string) *AuthnRequest {
		t.Helper()
		x := authnOpen + `ID="_1" Version="2.0"><saml:Issuer>sp</saml:Issuer><samlp:RequestedAuthnContext>`
		for _, r := range refs {
			x += `<saml:AuthnContextClassRef>` + r + `</saml:AuthnContextClassRef>`
		}
		x += `</samlp:RequestedAuthnContext></samlp:AuthnRequest>`
		r, err := ParseAuthnRequest([]byte(x))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, c := range []struct {
		refs []string
		want bool
	}{
		{nil, false},
		{[]string{ACPasswordProtected}, false},
		{[]string{ACUnspecified, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password"}, false},
		{[]string{ACRefedsMFA}, true},
		{[]string{"\n  " + ACRefedsMFA + "\n"}, true},
		{[]string{ACPasswordProtected, ACRefedsMFA}, true},
		{[]string{"http://schemas.microsoft.com/claims/multipartyauthn"}, true},
		{[]string{"http://schemas.microsoft.com/claims/multipartyauthn/extra"}, false},
		{[]string{"urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract"}, true},
		{[]string{"http://id.example/assurance/MultiFactor"}, true},
		{[]string{"https://refeds.org/profile/sfa"}, false},
		{[]string{ACRefedsMFA + "/other"}, false},
	} {
		if got := parse(c.refs...).RequestsMFA(); got != c.want {
			t.Errorf("RequestsMFA(%q) = %v, want %v", c.refs, got, c.want)
		}
	}
	if (&AuthnRequest{}).RequestsMFA() {
		t.Error("RequestsMFA true without a RequestedAuthnContext")
	}
}

// ---- Redirect binding signatures ----

// redirectQuery builds a signed query string the way an SP does: the
// signature covers SAMLRequest=..&RelayState=..&SigAlg=.. exactly as encoded.
func redirectQuery(t testing.TB, param, value, relay, alg string, signer crypto.Signer) (signedPart, query string) {
	t.Helper()
	signedPart = param + "=" + url.QueryEscape(value)
	if relay != "" {
		signedPart += "&RelayState=" + url.QueryEscape(relay)
	}
	signedPart += "&SigAlg=" + url.QueryEscape(alg)
	sig := rawSign(t, alg, signer, []byte(signedPart))
	return signedPart, signedPart + "&Signature=" + url.QueryEscape(b64(sig))
}

// Spec: saml / Valid RSA and ECDSA signatures
// Spec: saml / Unambiguous signed query
// Spec: saml / Tampered message or RelayState
func TestVerifyRedirectSignatureAlgorithms(t *testing.T) {
	r := rsaID(t, 0)
	p256, c256 := ecID(t, elliptic.P256())
	p384, c384 := ecID(t, elliptic.P384())
	p521, c521 := ecID(t, elliptic.P521())
	_, otherEC := ecID(t, elliptic.P256())
	payload := b64(deflate(t, []byte(`<samlp:AuthnRequest ID="_1"/>`)))
	for _, c := range []struct {
		alg    string
		signer crypto.Signer
		cert   *x509.Certificate
	}{
		{AlgRSASHA1, r.key, r.cert},
		{AlgRSASHA256, r.key, r.cert},
		{AlgRSASHA512, r.key, r.cert},
		{AlgECDSASHA256, p256, c256},
		{AlgECDSASHA384, p384, c384},
		{AlgECDSASHA512, p521, c521},
	} {
		t.Run(c.alg[strings.Index(c.alg, "#")+1:], func(t *testing.T) {
			for _, relay := range []string{"", "state/with spaces+&=?"} {
				_, q := redirectQuery(t, "SAMLRequest", payload, relay, c.alg, c.signer)
				signed, err := VerifyRedirectSignature(q, c.cert)
				if !signed || err != nil {
					t.Fatalf("valid signature rejected (relay %q): %v %v", relay, signed, err)
				}
				// Tampered payload.
				signed, err = VerifyRedirectSignature(strings.Replace(q, "SAMLRequest=", "SAMLRequest=A", 1), c.cert)
				if !signed {
					t.Fatal("tampered request reported as unsigned")
				}
				wantErr(t, err, "invalid request signature")
				// Wrong keys of both types.
				for _, wrong := range []*x509.Certificate{rsaID(t, 1).cert, otherEC} {
					signed, err = VerifyRedirectSignature(q, wrong)
					if !signed || err == nil {
						t.Fatalf("wrong key accepted: %v %v", signed, err)
					}
				}
			}
			// RelayState is covered by the signature: changing, adding or
			// removing it must fail.
			_, q := redirectQuery(t, "SAMLRequest", payload, "good", c.alg, c.signer)
			for _, bad := range []string{
				strings.Replace(q, "RelayState=good", "RelayState=evil", 1),
				strings.Replace(q, "&RelayState=good", "", 1),
			} {
				if _, err := VerifyRedirectSignature(bad, c.cert); err == nil {
					t.Fatalf("RelayState change accepted: %s", bad)
				}
			}
			_, q = redirectQuery(t, "SAMLRequest", payload, "", c.alg, c.signer)
			if _, err := VerifyRedirectSignature(q+"&RelayState=injected", c.cert); err == nil {
				t.Fatal("injected RelayState accepted")
			}
		})
	}
}

func TestVerifyRedirectSignatureEdgeCases(t *testing.T) {
	r := rsaID(t, 0)
	payload := b64(deflate(t, []byte(`<samlp:LogoutResponse ID="_1"/>`)))
	signedPart, q := redirectQuery(t, "SAMLRequest", payload, "rs", AlgRSASHA256, r.key)
	sigParam := q[strings.Index(q, "&Signature=")+1:]

	// No signature at all: (false, nil), with or without a certificate.
	for _, cert := range []*x509.Certificate{r.cert, nil} {
		signed, err := VerifyRedirectSignature(signedPart, cert)
		if signed || err != nil {
			t.Fatalf("unsigned query: %v %v", signed, err)
		}
	}
	if signed, err := VerifyRedirectSignature("", r.cert); signed || err != nil {
		t.Fatalf("empty query: %v %v", signed, err)
	}
	// Spec: saml / Signed message, no certificate registered
	// Signed, but the SP has no certificate.
	signed, err := VerifyRedirectSignature(q, nil)
	if !signed {
		t.Fatal("signed query reported as unsigned")
	}
	wantErr(t, err, "no certificate is configured")

	// Spec: saml / Parameters reordered
	// The signature covers the parameters in the fixed order
	// SAMLRequest, RelayState, SigAlg, whatever their order in the URL, and
	// unrelated parameters are ignored.
	parts := strings.Split(q, "&") // SAMLRequest, RelayState, SigAlg, Signature
	reordered := strings.Join([]string{parts[3], "utm=1", parts[2], parts[1], parts[0]}, "&")
	if signed, err := VerifyRedirectSignature(reordered, r.cert); !signed || err != nil {
		t.Fatalf("reordered query: %v %v", signed, err)
	}

	// Spec: saml / Sender's own percent-encoding
	// The signature is over the bytes as they were encoded by the sender.
	// An SP that uses lower-case percent-escapes must verify...
	lower := "SAMLRequest=" + strings.NewReplacer("%2B", "%2b", "%2F", "%2f", "%3D", "%3d").Replace(url.QueryEscape(payload)) +
		"&RelayState=a%2fb%20c" + "&SigAlg=" + strings.ToLower(url.QueryEscape(AlgRSASHA256))
	lowerSig := rawSign(t, AlgRSASHA256, r.key, []byte(lower))
	lowerQ := lower + "&Signature=" + url.QueryEscape(b64(lowerSig))
	if !strings.Contains(lower, "%2f") {
		t.Fatal("test bug: no lower-case escape present")
	}
	if signed, err := VerifyRedirectSignature(lowerQ, r.cert); !signed || err != nil {
		t.Fatalf("lower-case escapes: %v %v", signed, err)
	}
	// ...and re-encoding the same values differently must not.
	reencoded := strings.Replace(lowerQ, "a%2fb%20c", "a%2Fb+c", 1)
	if _, err := VerifyRedirectSignature(reencoded, r.cert); err == nil {
		t.Fatal("re-encoded query accepted")
	}

	// A SAMLResponse is verified the same way.
	_, respQ := redirectQuery(t, "SAMLResponse", payload, "", AlgRSASHA256, r.key)
	if signed, err := VerifyRedirectSignature(respQ, r.cert); !signed || err != nil {
		t.Fatalf("SAMLResponse: %v %v", signed, err)
	}
	// Spec: saml / Request presented as a response
	// Presenting a signed SAMLRequest as a SAMLResponse must fail.
	if _, err := VerifyRedirectSignature(strings.Replace(q, "SAMLRequest=", "SAMLResponse=", 1), r.cert); err == nil {
		t.Fatal("renamed parameter accepted")
	}

	// Spec: saml / Unsupported, missing or mismatched algorithm
	// Unknown, missing and mismatched algorithms.
	unk := signedPart[:strings.Index(signedPart, "&SigAlg=")] + "&SigAlg=" + url.QueryEscape("http://www.w3.org/2001/04/xmldsig-more#rsa-md5")
	_, err = VerifyRedirectSignature(unk+"&"+sigParam, r.cert)
	wantErr(t, err, "unsupported signature algorithm")
	noAlg := signedPart[:strings.Index(signedPart, "&SigAlg=")]
	signed, err = VerifyRedirectSignature(noAlg+"&"+sigParam, r.cert)
	if !signed {
		t.Fatal("query with Signature but no SigAlg reported as unsigned")
	}
	wantErr(t, err, "unsupported signature algorithm")
	// Downgrade: same signature, different declared algorithm.
	_, err = VerifyRedirectSignature(strings.Replace(q, url.QueryEscape(AlgRSASHA256), url.QueryEscape(AlgRSASHA1), 1), r.cert)
	wantErr(t, err, "invalid request signature")
	// RSA algorithm with an EC certificate and the reverse.
	ecKey, ecCert := ecID(t, elliptic.P256())
	_, err = VerifyRedirectSignature(q, ecCert)
	wantErr(t, err, "no RSA key")
	_, ecQ := redirectQuery(t, "SAMLRequest", payload, "", AlgECDSASHA256, ecKey)
	_, err = VerifyRedirectSignature(ecQ, r.cert)
	wantErr(t, err, "no EC key")

	// Spec: saml / Malformed signature value
	// Malformed Signature values.
	for _, bad := range []string{"Signature=%ZZ", "Signature=not*base64", "Signature="} {
		signed, err := VerifyRedirectSignature(signedPart+"&"+bad, r.cert)
		if !signed || err == nil {
			t.Fatalf("%s: %v %v", bad, signed, err)
		}
	}
	_, err = VerifyRedirectSignature(signedPart+"&Signature=%ZZ", r.cert)
	wantErr(t, err, "bad Signature encoding")
	_, err = VerifyRedirectSignature(signedPart+"&Signature=not*base64", r.cert)
	wantErr(t, err, "bad Signature encoding")
	// A truncated signature.
	short := signedPart + "&Signature=" + url.QueryEscape(b64([]byte{1, 2, 3}))
	_, err = VerifyRedirectSignature(short, r.cert)
	wantErr(t, err, "invalid request signature")

	// Spec: saml / Duplicate parameter
	// A signed query that repeats one of the parameters the signature is
	// about is refused wherever the extra one sits: which occurrence wins
	// must never depend on two parsers agreeing.
	for _, dup := range []string{"SAMLRequest=evil", "RelayState=evil", "SigAlg=evil", "Signature=evil", "SAMLReques%74=evil", "Signatur%65=evil"} {
		name, _, _ := strings.Cut(dup, "=")
		name, _ = url.QueryUnescape(name)
		for where, query := range map[string]string{"trailing": q + "&" + dup, "leading": dup + "&" + q} {
			signed, err := VerifyRedirectSignature(query, r.cert)
			if !signed || err == nil {
				t.Errorf("%s duplicate %s accepted: %v %v", where, dup, signed, err)
			} else if where == "trailing" && !strings.Contains(err.Error(), name+" appears more than once") {
				t.Errorf("%s duplicate %s: error %q does not name the parameter", where, dup, err)
			}
		}
	}

	// Spec: saml / Request and response in one query
	for where, query := range map[string]string{"trailing": q + "&SAMLResponse=evil", "leading": "SAMLResponse=evil&" + q} {
		signed, err := VerifyRedirectSignature(query, r.cert)
		if !signed || err == nil {
			t.Errorf("%s SAMLResponse beside a signed SAMLRequest accepted: %v %v", where, signed, err)
		} else if !strings.Contains(err.Error(), "both SAMLRequest and SAMLResponse") {
			t.Errorf("%s SAMLResponse: error %q", where, err)
		}
	}
	// Unsigned queries are not judged: the caller applies the SP's policy.
	if signed, err := VerifyRedirectSignature(signedPart+"&SAMLRequest=again&SAMLResponse=x", r.cert); signed || err != nil {
		t.Errorf("unsigned query with repeated parameters: %v %v", signed, err)
	}
}

// A parameter name can itself be percent-encoded. net/http decodes names, so
// a handler reading "SAMLRequest" would get the value of a "SAMLReques%74"
// that comes first. The check matches names the same way, and refuses a
// signed query in which a name it cares about then appears twice.
// Spec: saml / Percent-encoded parameter name
func TestVerifyRedirectSignatureEncodedParameterName(t *testing.T) {
	r := rsaID(t, 0)
	payload := b64(deflate(t, []byte(`<samlp:AuthnRequest ID="_1"/>`)))
	_, q := redirectQuery(t, "SAMLRequest", payload, "", AlgRSASHA256, r.key)
	forged := "SAMLReques%74=" + url.QueryEscape(b64(deflate(t, []byte(`<samlp:AuthnRequest ID="_evil"/>`)))) + "&" + q
	vals, err := url.ParseQuery(forged)
	if err != nil {
		t.Fatal(err)
	}
	if vals.Get("SAMLRequest") == payload {
		t.Fatal("test bug: net/url did not pick the forged value")
	}
	if signed, err := VerifyRedirectSignature(forged, r.cert); !signed || err == nil {
		t.Errorf("signature reported valid although the SAMLRequest a server reads is not the signed one: %v %v", signed, err)
	}

	// Spec: saml / Percent-encoded RelayState name
	// The same trick with RelayState: the query was signed without one.
	withRelay := q + "&RelayStat%65=evil"
	if vals, _ := url.ParseQuery(withRelay); vals.Get("RelayState") != "evil" {
		t.Fatal("test bug: net/url did not decode the RelayState name")
	}
	if signed, err := VerifyRedirectSignature(withRelay, r.cert); !signed || err == nil {
		t.Errorf("unsigned RelayState under an encoded name accepted: %v %v", signed, err)
	}
	// A Signature hidden under an encoded name is still found and checked.
	hidden := strings.Replace(q, "&Signature=", "&Signatur%65=", 1)
	if signed, err := VerifyRedirectSignature(hidden, r.cert); !signed || err != nil {
		t.Errorf("signature under an encoded name: %v %v", signed, err)
	}
	if signed, err := VerifyRedirectSignature(strings.Replace(hidden, "SAMLRequest=", "SAMLRequest=A", 1), r.cert); !signed || err == nil {
		t.Fatalf("tampered query with the signature under an encoded name: %v %v", signed, err)
	}
}

// ---- certificates ----

func TestParseCertificate(t *testing.T) {
	r := rsaID(t, 0)
	if c, err := ParseCertificate(""); c != nil || err != nil {
		t.Fatalf("empty: %v %v", c, err)
	}
	if c, err := ParseCertificate(" \n\t "); c != nil || err != nil {
		t.Fatalf("blank: %v %v", c, err)
	}
	p := pemCert(r.der)
	bare := b64(r.der)
	wrapped := ""
	for i := 0; i < len(bare); i += 64 {
		wrapped += "  " + bare[i:min(i+64, len(bare))] + "\r\n"
	}
	for name, in := range map[string]string{"pem": p, "pem_padded": "\n\n" + p + "\n", "bare": bare, "bare_wrapped": wrapped} {
		c, err := ParseCertificate(in)
		if err != nil || c == nil || !bytes.Equal(c.Raw, r.der) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := ParseCertificate("definitely not a certificate!")
	wantErr(t, err, "neither PEM nor base64 DER")
	// Valid base64 / valid PEM armour around bytes that are not a certificate.
	if c, err := ParseCertificate(b64([]byte("hello world"))); err == nil || c != nil {
		t.Fatalf("base64 garbage: %v %v", c, err)
	}
	if c, err := ParseCertificate("-----BEGIN CERTIFICATE-----\n" + b64([]byte("hello world")) + "\n-----END CERTIFICATE-----\n"); err == nil || c != nil {
		t.Fatalf("PEM garbage: %v %v", c, err)
	}
	if c, err := ParseCertificate(b64(r.der[:len(r.der)-10])); err == nil || c != nil {
		t.Fatalf("truncated DER: %v %v", c, err)
	}
}

// ---- Response building ----

type parsedResponse struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol Response"`
	ID           string   `xml:"ID,attr"`
	Version      string   `xml:"Version,attr"`
	IssueInstant string   `xml:"IssueInstant,attr"`
	Destination  string   `xml:"Destination,attr"`
	InResponseTo *string  `xml:"InResponseTo,attr"`
	Issuer       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *struct {
		Cert string `xml:"KeyInfo>X509Data>X509Certificate"`
	} `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`
	Status struct {
		Code struct {
			Value string `xml:"Value,attr"`
			Sub   *struct {
				Value string `xml:"Value,attr"`
			} `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusCode"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusCode"`
		Message *string `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusMessage"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
	Assertion *parsedAssertion `xml:"urn:oasis:names:tc:SAML:2.0:assertion Assertion"`
	Encrypted *struct {
		Inner string `xml:",innerxml"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion EncryptedAssertion"`
}

type parsedAssertion struct {
	ID           string `xml:"ID,attr"`
	Version      string `xml:"Version,attr"`
	IssueInstant string `xml:"IssueInstant,attr"`
	Issuer       string `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Signature    *struct {
		Cert string `xml:"KeyInfo>X509Data>X509Certificate"`
	} `xml:"http://www.w3.org/2000/09/xmldsig# Signature"`
	Subject struct {
		NameID struct {
			Format string `xml:"Format,attr"`
			Value  string `xml:",chardata"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
		Confirmation struct {
			Method string `xml:"Method,attr"`
			Data   struct {
				NotOnOrAfter string  `xml:"NotOnOrAfter,attr"`
				Recipient    string  `xml:"Recipient,attr"`
				InResponseTo *string `xml:"InResponseTo,attr"`
			} `xml:"urn:oasis:names:tc:SAML:2.0:assertion SubjectConfirmationData"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:assertion SubjectConfirmation"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion Subject"`
	Conditions struct {
		NotBefore    string   `xml:"NotBefore,attr"`
		NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
		Audiences    []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AudienceRestriction>Audience"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion Conditions"`
	AuthnStatement struct {
		AuthnInstant        string `xml:"AuthnInstant,attr"`
		SessionIndex        string `xml:"SessionIndex,attr"`
		SessionNotOnOrAfter string `xml:"SessionNotOnOrAfter,attr"`
		ClassRef            string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContext>AuthnContextClassRef"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnStatement"`
	AttributeStatements []struct {
		Attributes []struct {
			Name       string   `xml:"Name,attr"`
			NameFormat string   `xml:"NameFormat,attr"`
			Values     []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeValue"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:assertion Attribute"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion AttributeStatement"`
}

func parseResponse(t testing.TB, x string) *parsedResponse {
	t.Helper()
	var r parsedResponse
	if err := xml.Unmarshal([]byte(x), &r); err != nil {
		t.Fatalf("response is not well-formed: %v\n%s", err, x)
	}
	return &r
}

// assertionXML cuts the (standalone, canonical) assertion out of a response.
func assertionXML(t testing.TB, resp string) string {
	t.Helper()
	a := between(resp, "<saml:Assertion ", "</saml:Assertion>")
	if a == "" {
		t.Fatal("no assertion in response")
	}
	return a
}

var testNow = time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)

func baseParams() ResponseParams {
	return ResponseParams{
		Issuer: "https://idp.test/saml/metadata", Destination: "https://sp.test/acs?x=1&y=2", Audience: "https://sp.test/metadata",
		InResponseTo: "_req42", NameID: "alice@example.test", NameIDFormat: NameIDEmail, SessionIndex: "_sess1",
		AuthnInstant: testNow.Add(-10 * time.Minute), AuthnContext: ACRefedsMFA,
		Attributes: []Attribute{
			{"email", []string{"alice@example.test"}},
			{"groups", []string{"admins", "R&D <core>"}},
			{"empty", nil},
		},
		SignAssertion: true, SignResponse: true, Now: testNow,
	}
}

func TestBuildResponseContent(t *testing.T) {
	id := rsaID(t, 0)
	p := baseParams()
	x, err := BuildResponse(p, id.key, id.der)
	if err != nil {
		t.Fatal(err)
	}
	r := parseResponse(t, x)
	if r.Version != "2.0" || r.IssueInstant != "2026-05-06T07:08:09Z" || r.Destination != p.Destination {
		t.Fatalf("response attributes: %+v", r)
	}
	if r.InResponseTo == nil || *r.InResponseTo != "_req42" {
		t.Fatalf("InResponseTo: %v", r.InResponseTo)
	}
	if r.Issuer != p.Issuer || r.Status.Code.Value != StatusSuccess || r.Status.Code.Sub != nil || r.Status.Message != nil {
		t.Fatalf("issuer/status: %q %+v", r.Issuer, r.Status)
	}
	// Schema order: Issuer, Signature, Status, Assertion.
	iIssuer, iSig, iStatus, iAssertion := strings.Index(x, "<saml:Issuer"), strings.Index(x, "<ds:Signature"), strings.Index(x, "<samlp:Status>"), strings.Index(x, "<saml:Assertion")
	if iIssuer < 0 || !(iIssuer < iSig && iSig < iStatus && iStatus < iAssertion) {
		t.Fatalf("element order: issuer %d signature %d status %d assertion %d", iIssuer, iSig, iStatus, iAssertion)
	}
	a := r.Assertion
	if a == nil || r.Encrypted != nil {
		t.Fatal("expected a plain assertion")
	}
	if a.ID == "" || a.ID == r.ID || a.Version != "2.0" || a.IssueInstant != "2026-05-06T07:08:09Z" || a.Issuer != p.Issuer {
		t.Fatalf("assertion attributes: %+v", a)
	}
	if a.Subject.NameID.Value != p.NameID || a.Subject.NameID.Format != NameIDEmail {
		t.Fatalf("NameID: %+v", a.Subject.NameID)
	}
	sc := a.Subject.Confirmation
	if sc.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || sc.Data.Recipient != p.Destination ||
		sc.Data.InResponseTo == nil || *sc.Data.InResponseTo != "_req42" || sc.Data.NotOnOrAfter != "2026-05-06T07:13:09Z" {
		t.Fatalf("SubjectConfirmation: %+v", sc)
	}
	// Spec: saml / Validity window and recipient
	// Default lifetime is five minutes, with 30 seconds of clock-skew leeway.
	if a.Conditions.NotBefore != "2026-05-06T07:07:39Z" || a.Conditions.NotOnOrAfter != "2026-05-06T07:13:09Z" {
		t.Fatalf("Conditions: %+v", a.Conditions)
	}
	if len(a.Conditions.Audiences) != 1 || a.Conditions.Audiences[0] != p.Audience {
		t.Fatalf("Audience: %v", a.Conditions.Audiences)
	}
	as := a.AuthnStatement
	if as.AuthnInstant != "2026-05-06T06:58:09Z" || as.SessionIndex != "_sess1" || as.SessionNotOnOrAfter != "2026-05-06T15:08:09Z" || as.ClassRef != ACRefedsMFA {
		t.Fatalf("AuthnStatement: %+v", as)
	}
	if len(a.AttributeStatements) != 1 || len(a.AttributeStatements[0].Attributes) != 3 {
		t.Fatalf("AttributeStatement: %+v", a.AttributeStatements)
	}
	attrs := a.AttributeStatements[0].Attributes
	if attrs[0].Name != "email" || len(attrs[0].Values) != 1 || attrs[0].Values[0] != "alice@example.test" ||
		attrs[1].Name != "groups" || len(attrs[1].Values) != 2 || attrs[1].Values[1] != "R&D <core>" ||
		attrs[2].Name != "empty" || len(attrs[2].Values) != 0 {
		t.Fatalf("attributes: %+v", attrs)
	}
	for _, at := range attrs {
		if at.NameFormat != "urn:oasis:names:tc:SAML:2.0:attrname-format:basic" {
			t.Fatalf("NameFormat: %q", at.NameFormat)
		}
	}
	// Both signatures embed the IdP certificate and verify independently.
	if r.Signature == nil || a.Signature == nil || r.Signature.Cert != b64(id.der) || a.Signature.Cert != b64(id.der) {
		t.Fatal("signatures or embedded certificates missing")
	}
	// Spec: saml / Verified by an independent implementation
	if err := checkBuiltSignature(x, &id.key.PublicKey); err != nil {
		t.Fatalf("response signature: %v", err)
	}
	ax := assertionXML(t, x)
	if err := checkBuiltSignature(ax, &id.key.PublicKey); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	// And through the package's real canonicalizer.
	if err := VerifyXMLSignature([]byte(x), id.cert); err != nil {
		t.Fatalf("response: %v", err)
	}
	if err := VerifyXMLSignature([]byte(ax), id.cert); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	if err := VerifyXMLSignature([]byte(x), rsaID(t, 1).cert); err == nil {
		t.Fatal("response verified with another key")
	}
	// The output is already canonical: re-canonicalizing changes nothing.
	tree, err := parseTree([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := modeFor(ExcC14N, "")
	if got := string(canonicalize(tree, nil, m)); got != x {
		t.Fatal("BuildResponse output is not in exc-c14n form")
	}
}

func TestBuildResponseVariants(t *testing.T) {
	id := rsaID(t, 0)

	// IdP-initiated: no InResponseTo anywhere; custom lifetime; no attributes.
	p := baseParams()
	p.InResponseTo, p.Attributes, p.Lifetime = "", nil, time.Hour
	p.NameIDFormat, p.AuthnContext = NameIDPersistent, ACPasswordProtected
	x, err := BuildResponse(p, id.key, id.der)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(x, "InResponseTo") {
		t.Fatal("InResponseTo present in an IdP-initiated response")
	}
	if strings.Contains(x, "AttributeStatement") {
		t.Fatal("empty AttributeStatement emitted")
	}
	r := parseResponse(t, x)
	if r.Assertion.Conditions.NotOnOrAfter != "2026-05-06T08:08:09Z" || r.Assertion.Subject.Confirmation.Data.NotOnOrAfter != "2026-05-06T08:08:09Z" {
		t.Fatalf("lifetime not honoured: %+v", r.Assertion.Conditions)
	}
	if r.Assertion.Subject.NameID.Format != NameIDPersistent || r.Assertion.AuthnStatement.ClassRef != ACPasswordProtected {
		t.Fatalf("format/context: %+v", r.Assertion)
	}

	// Which elements get signed.
	for _, c := range []struct {
		name                        string
		signAssertion, signResponse bool
		wantAssertion, wantResponse bool
		wantSignatures              int
	}{
		{signAssertion: true, signResponse: true, wantAssertion: true, wantResponse: true, wantSignatures: 2, name: "both"},
		{signAssertion: true, signResponse: false, wantAssertion: true, wantResponse: false, wantSignatures: 1, name: "assertion_only"},
		{signAssertion: false, signResponse: true, wantAssertion: false, wantResponse: true, wantSignatures: 1, name: "response_only"},
		// Something is always signed: with neither flag the Response is.
		{signAssertion: false, signResponse: false, wantAssertion: false, wantResponse: true, wantSignatures: 1, name: "neither"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := baseParams()
			p.SignAssertion, p.SignResponse = c.signAssertion, c.signResponse
			x, err := BuildResponse(p, id.key, id.der)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(x, "<ds:Signature "); n != c.wantSignatures {
				t.Fatalf("%d signatures, want %d", n, c.wantSignatures)
			}
			r := parseResponse(t, x)
			if (r.Signature != nil) != c.wantResponse || (r.Assertion.Signature != nil) != c.wantAssertion {
				t.Fatalf("response signed %v, assertion signed %v", r.Signature != nil, r.Assertion.Signature != nil)
			}
			if c.wantResponse {
				if err := checkBuiltSignature(x, &id.key.PublicKey); err != nil {
					t.Fatalf("response signature: %v", err)
				}
				if err := VerifyXMLSignature([]byte(x), id.cert); err != nil {
					t.Fatal(err)
				}
			} else if err := VerifyXMLSignature([]byte(x), id.cert); err != ErrNotSigned {
				t.Fatalf("response: want ErrNotSigned, got %v", err)
			}
			ax := assertionXML(t, x)
			if c.wantAssertion {
				if err := checkBuiltSignature(ax, &id.key.PublicKey); err != nil {
					t.Fatalf("assertion signature: %v", err)
				}
				if err := VerifyXMLSignature([]byte(ax), id.cert); err != nil {
					t.Fatal(err)
				}
			} else if err := VerifyXMLSignature([]byte(ax), id.cert); err != ErrNotSigned {
				t.Fatalf("assertion: want ErrNotSigned, got %v", err)
			}
		})
	}

	// Without Now the current time is used.
	p = baseParams()
	p.Now = time.Time{}
	before := time.Now().Add(-2 * time.Second)
	x, err = BuildResponse(p, id.key, id.der)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := time.Parse(time.RFC3339, parseResponse(t, x).IssueInstant)
	if err != nil || issued.Before(before) || issued.After(time.Now().Add(2*time.Second)) {
		t.Fatalf("IssueInstant %v not close to now (%v)", issued, err)
	}

	// IDs are fresh for every response.
	y, _ := BuildResponse(baseParams(), id.key, id.der)
	z, _ := BuildResponse(baseParams(), id.key, id.der)
	ry, rz := parseResponse(t, y), parseResponse(t, z)
	if ry.ID == rz.ID || ry.Assertion.ID == rz.Assertion.ID {
		t.Fatal("IDs reused between responses")
	}

	// Signing failures are returned, for both the assertion and the response.
	for _, signAssertion := range []bool{true, false} {
		p := baseParams()
		p.SignAssertion = signAssertion
		if out, err := BuildResponse(p, brokenRSAKey(t), id.der); err == nil || out != "" {
			t.Fatalf("SignAssertion=%v: unusable key produced %q, %v", signAssertion, out, err)
		}
	}
}

// Spec: fault-injection / Faults in the response builder
func TestBuildResponseFaults(t *testing.T) {
	id := rsaID(t, 0)
	build := func(t *testing.T, fault string, mod func(*ResponseParams)) (string, *parsedResponse) {
		t.Helper()
		p := baseParams()
		p.Fault = fault
		if mod != nil {
			mod(&p)
		}
		x, err := BuildResponse(p, id.key, id.der)
		if err != nil {
			t.Fatal(err)
		}
		return x, parseResponse(t, x)
	}
	// Both signatures of a response must be intact (independently checked).
	sigsValid := func(t *testing.T, x string) {
		t.Helper()
		if err := checkBuiltSignature(x, &id.key.PublicKey); err != nil {
			t.Fatalf("response signature: %v", err)
		}
		if err := checkBuiltSignature(assertionXML(t, x), &id.key.PublicKey); err != nil {
			t.Fatalf("assertion signature: %v", err)
		}
	}
	_, ok := build(t, FaultNone, nil)

	t.Run("expired", func(t *testing.T) {
		x, r := build(t, FaultExpired, nil)
		c := r.Assertion.Conditions
		if c.NotBefore != "2026-05-06T05:08:09Z" || c.NotOnOrAfter != "2026-05-06T06:08:09Z" {
			t.Fatalf("Conditions: %+v", c)
		}
		if got := r.Assertion.Subject.Confirmation.Data.NotOnOrAfter; got != "2026-05-06T06:08:09Z" {
			t.Fatalf("SubjectConfirmationData NotOnOrAfter: %s", got)
		}
		end, _ := time.Parse(time.RFC3339, c.NotOnOrAfter)
		if !end.Before(testNow) {
			t.Fatal("assertion is not expired")
		}
		// Only the validity window differs, and the signatures stay valid so
		// the SP has to check the times.
		if r.Issuer != ok.Issuer || r.Assertion.Conditions.Audiences[0] != ok.Assertion.Conditions.Audiences[0] || r.Assertion.Subject.NameID.Value != "alice@example.test" {
			t.Fatal("expired fault changed unrelated content")
		}
		sigsValid(t, x)
	})
	t.Run("wrong_audience", func(t *testing.T) {
		x, r := build(t, FaultWrongAudience, nil)
		if a := r.Assertion.Conditions.Audiences; len(a) != 1 || a[0] != "urn:idpify:wrong-audience" {
			t.Fatalf("Audience: %v", a)
		}
		if strings.Contains(x, "<saml:Audience>https://sp.test/metadata<") {
			t.Fatal("real audience still present")
		}
		if r.Issuer != ok.Issuer || r.Assertion.Issuer != ok.Assertion.Issuer || r.Assertion.Conditions.NotOnOrAfter != ok.Assertion.Conditions.NotOnOrAfter {
			t.Fatal("wrong_audience fault changed unrelated content")
		}
		sigsValid(t, x)
	})
	t.Run("wrong_issuer", func(t *testing.T) {
		x, r := build(t, FaultWrongIssuer, nil)
		want := "https://idp.test/saml/metadata/wrong-issuer"
		if r.Issuer != want || r.Assertion.Issuer != want {
			t.Fatalf("issuers: %q %q", r.Issuer, r.Assertion.Issuer)
		}
		if r.Assertion.Conditions.Audiences[0] != "https://sp.test/metadata" {
			t.Fatal("wrong_issuer fault changed the audience")
		}
		sigsValid(t, x)
	})
	t.Run("bad_signature", func(t *testing.T) {
		x, r := build(t, FaultBadSignature, nil)
		if r.Signature == nil || r.Assertion.Signature == nil {
			t.Fatal("signatures must still be present")
		}
		if got := r.Assertion.Subject.NameID.Value; got == "alice@example.test" || !strings.HasPrefix(got, "alice@example.test") {
			t.Fatalf("NameID %q was not altered after signing", got)
		}
		if err := checkBuiltSignature(x, &id.key.PublicKey); err == nil {
			t.Fatal("response signature still valid")
		}
		if err := checkBuiltSignature(assertionXML(t, x), &id.key.PublicKey); err == nil {
			t.Fatal("assertion signature still valid")
		}
		wantErr(t, VerifyXMLSignature([]byte(x), id.cert), "digest mismatch")
		wantErr(t, VerifyXMLSignature([]byte(assertionXML(t, x)), id.cert), "digest mismatch")
	})
	t.Run("bad_signature_single_signature", func(t *testing.T) {
		x, _ := build(t, FaultBadSignature, func(p *ResponseParams) { p.SignResponse = false })
		wantErr(t, VerifyXMLSignature([]byte(assertionXML(t, x)), id.cert), "digest mismatch")
		x, _ = build(t, FaultBadSignature, func(p *ResponseParams) { p.SignAssertion = false })
		wantErr(t, VerifyXMLSignature([]byte(x), id.cert), "digest mismatch")
		if err := checkBuiltSignature(x, &id.key.PublicKey); err == nil {
			t.Fatal("response signature still valid")
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		for _, flags := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
			x, r := build(t, FaultUnsigned, func(p *ResponseParams) { p.SignAssertion, p.SignResponse = flags[0], flags[1] })
			if strings.Contains(x, "Signature") || r.Signature != nil || r.Assertion.Signature != nil {
				t.Fatalf("flags %v: signature present", flags)
			}
			if err := VerifyXMLSignature([]byte(x), id.cert); err != ErrNotSigned {
				t.Fatalf("flags %v: %v", flags, err)
			}
			// Otherwise the content is the normal one.
			if r.Issuer != ok.Issuer || r.Assertion.Subject.NameID.Value != "alice@example.test" || r.Assertion.Conditions.Audiences[0] != "https://sp.test/metadata" {
				t.Fatal("unsigned fault changed content")
			}
		}
	})
	t.Run("unknown_fault_is_ignored", func(t *testing.T) {
		x, r := build(t, "no_such_fault", nil)
		if r.Issuer != ok.Issuer || r.Assertion.Conditions.NotOnOrAfter != ok.Assertion.Conditions.NotOnOrAfter {
			t.Fatal("unknown fault changed content")
		}
		sigsValid(t, x)
	})
}

// Spec: saml / Error response
func TestBuildErrorResponse(t *testing.T) {
	x := BuildErrorResponse("https://idp.test/metadata", "https://sp.test/acs", "_req9", StatusResponder, StatusNoPassive, "Cannot authenticate <passively> & quietly", time.Now())
	r := parseResponse(t, x)
	if r.Version != "2.0" || r.Destination != "https://sp.test/acs" || r.Issuer != "https://idp.test/metadata" {
		t.Fatalf("attributes: %+v", r)
	}
	if !regexp.MustCompile(`^_[0-9a-f]{40}$`).MatchString(r.ID) {
		t.Fatalf("ID %q", r.ID)
	}
	if r.InResponseTo == nil || *r.InResponseTo != "_req9" {
		t.Fatalf("InResponseTo: %v", r.InResponseTo)
	}
	if r.Status.Code.Value != StatusResponder || r.Status.Code.Sub == nil || r.Status.Code.Sub.Value != StatusNoPassive {
		t.Fatalf("status codes: %+v", r.Status.Code)
	}
	if r.Status.Message == nil || *r.Status.Message != "Cannot authenticate <passively> & quietly" {
		t.Fatalf("message: %v", r.Status.Message)
	}
	if r.Assertion != nil || r.Encrypted != nil || r.Signature != nil || strings.Contains(x, "Assertion") || strings.Contains(x, "Signature") {
		t.Fatal("an error response must carry no assertion and no signature")
	}
	issued, err := time.Parse(time.RFC3339, r.IssueInstant)
	if err != nil || time.Since(issued) > time.Minute || time.Until(issued) > time.Minute {
		t.Fatalf("IssueInstant %q", r.IssueInstant)
	}
	if !strings.HasPrefix(x, `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="https://sp.test/acs" ID="`) {
		t.Fatalf("unexpected start: %.120s", x)
	}
	if strings.Index(x, "<saml:Issuer") > strings.Index(x, "<samlp:Status>") {
		t.Fatal("Issuer must precede Status")
	}

	// No second-level code, no message, no InResponseTo.
	x = BuildErrorResponse("idp", "https://sp.test/acs", "", StatusRequester, "", "", time.Now())
	r = parseResponse(t, x)
	if r.Status.Code.Value != StatusRequester || r.Status.Code.Sub != nil || r.Status.Message != nil || r.InResponseTo != nil {
		t.Fatalf("minimal error response: %+v", r)
	}
	if strings.Contains(x, "InResponseTo") || strings.Contains(x, "StatusMessage") || strings.Count(x, "<samlp:StatusCode") != 1 {
		t.Fatalf("unexpected optional content: %s", x)
	}
	if y := BuildErrorResponse("idp", "https://sp.test/acs", "", StatusRequester, "", "", time.Now()); parseResponse(t, y).ID == r.ID {
		t.Fatal("ID reused")
	}
}

// ---- metadata ----

type parsedIdPMetadata struct {
	XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID string   `xml:"entityID,attr"`
	IDP      struct {
		WantSigned string `xml:"WantAuthnRequestsSigned,attr"`
		Protocols  string `xml:"protocolSupportEnumeration,attr"`
		Keys       []struct {
			Use  string `xml:"use,attr"`
			Cert string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		SLO []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleLogoutService"`
		NameIDFormats []string `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
		SSO           []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleSignOnService"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
}

func TestIdPMetadata(t *testing.T) {
	id := rsaID(t, 0)
	x := IdPMetadata("https://idp.test/saml/metadata", "https://idp.test/saml/sso?a=1&b=2", "https://idp.test/saml/slo", id.der)
	if !strings.HasPrefix(x, `<?xml version="1.0" encoding="UTF-8"?>`+"\n<md:EntityDescriptor ") {
		t.Fatalf("unexpected start: %.80s", x)
	}
	var md parsedIdPMetadata
	if err := xml.Unmarshal([]byte(x), &md); err != nil {
		t.Fatal(err)
	}
	if md.EntityID != "https://idp.test/saml/metadata" || md.IDP.Protocols != NSProtocol || md.IDP.WantSigned != "false" {
		t.Fatalf("descriptor: %+v", md)
	}
	if len(md.IDP.Keys) != 1 || md.IDP.Keys[0].Use != "signing" {
		t.Fatalf("keys: %+v", md.IDP.Keys)
	}
	der, err := base64.StdEncoding.DecodeString(md.IDP.Keys[0].Cert)
	if err != nil || !bytes.Equal(der, id.der) {
		t.Fatal("metadata certificate is not the IdP certificate")
	}
	if c, err := ParseCertificate(md.IDP.Keys[0].Cert); err != nil || !c.Equal(id.cert) {
		t.Fatalf("certificate not parseable: %v", err)
	}
	// Spec: saml / Bindings and NameID formats
	wantBindings := []string{BindingRedirect, BindingPOST}
	if len(md.IDP.SSO) != 2 || len(md.IDP.SLO) != 2 {
		t.Fatalf("services: %+v %+v", md.IDP.SSO, md.IDP.SLO)
	}
	for i, b := range wantBindings {
		if md.IDP.SSO[i].Binding != b || md.IDP.SSO[i].Location != "https://idp.test/saml/sso?a=1&b=2" {
			t.Errorf("SSO[%d]: %+v", i, md.IDP.SSO[i])
		}
		if md.IDP.SLO[i].Binding != b || md.IDP.SLO[i].Location != "https://idp.test/saml/slo" {
			t.Errorf("SLO[%d]: %+v", i, md.IDP.SLO[i])
		}
	}
	wantFormats := []string{NameIDEmail, NameIDPersistent, NameIDTransient, NameIDUnspecified}
	if strings.Join(md.IDP.NameIDFormats, " ") != strings.Join(wantFormats, " ") {
		t.Fatalf("NameIDFormats: %v", md.IDP.NameIDFormats)
	}
	// Schema order inside IDPSSODescriptor.
	pos := func(s string) int { return strings.Index(x, s) }
	if !(pos("<md:KeyDescriptor") < pos("<md:SingleLogoutService") && pos("<md:SingleLogoutService") < pos("<md:NameIDFormat") &&
		pos("<md:NameIDFormat") < pos("<md:SingleSignOnService")) {
		t.Fatal("IDPSSODescriptor children out of schema order")
	}

	// Spec: saml / No logout URL (metadata)
	// Without an SLO URL no SingleLogoutService is advertised.
	x = IdPMetadata("idp", "https://idp.test/sso", "", id.der)
	if strings.Contains(x, "SingleLogoutService") {
		t.Fatal("SingleLogoutService advertised without an SLO URL")
	}
	md = parsedIdPMetadata{}
	if err := xml.Unmarshal([]byte(x), &md); err != nil || len(md.IDP.SSO) != 2 || len(md.IDP.SLO) != 0 || md.EntityID != "idp" {
		t.Fatalf("no-SLO metadata: %+v %v", md, err)
	}
}

func spMetadata(entityAttrs, spAttrs, body string) string {
	return `<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ` + entityAttrs + `>` +
		`<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ` + spAttrs + `>` + body + `</md:SPSSODescriptor></md:EntityDescriptor>`
}

func keyDescriptor(use, certB64 string) string {
	u := ""
	if use != "" {
		u = ` use="` + use + `"`
	}
	return `<md:KeyDescriptor` + u + `><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + certB64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`
}

const (
	acsPOST     = `<md:AssertionConsumerService Binding="` + BindingPOST + `" Location="https://sp.test/acs" index="0"/>`
	acsArtifact = `<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://sp.test/artifact" index="1"/>`
)

func TestParseSPMetadata(t *testing.T) {
	a, b := rsaID(t, 0), rsaID(t, 1)
	// PEM round trip helper: the stored PEM must parse back to the same cert.
	same := func(t *testing.T, pemStr string, want *x509.Certificate) {
		t.Helper()
		if !strings.HasPrefix(pemStr, "-----BEGIN CERTIFICATE-----\n") {
			t.Fatalf("not PEM: %q", pemStr)
		}
		c, err := ParseCertificate(pemStr)
		if err != nil || !c.Equal(want) {
			t.Fatalf("certificate mismatch: %v", err)
		}
	}
	wrap := func(s string) string {
		out := "\n"
		for i := 0; i < len(s); i += 60 {
			out += "        " + s[i:min(i+60, len(s))] + "\n"
		}
		return out
	}

	t.Run("full", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="https://sp.test/metadata"`, `AuthnRequestsSigned="true" WantAssertionsSigned="true"`,
			keyDescriptor("signing", wrap(b64(a.der)))+keyDescriptor("encryption", b64(b.der))+
				`<md:SingleLogoutService Binding="`+BindingPOST+`" Location="https://sp.test/slo-post"/>`+
				`<md:SingleLogoutService Binding="`+BindingRedirect+`" Location="https://sp.test/slo-redirect"/>`+
				`<md:NameIDFormat> `+NameIDPersistent+` </md:NameIDFormat><md:NameIDFormat>`+NameIDEmail+`</md:NameIDFormat>`+
				acsArtifact+acsPOST+
				`<md:AssertionConsumerService Binding="`+BindingPOST+`" Location="https://sp.test/acs2" index="2"/>`+
				`<md:AssertionConsumerService Binding="`+BindingPOST+`" Location="" index="3"/>`)))
		if err != nil {
			t.Fatal(err)
		}
		if md.EntityID != "https://sp.test/metadata" || !md.SignsRequest || !md.WantsSignedAssert {
			t.Fatalf("flags: %+v", md)
		}
		// Only HTTP-POST endpoints with a location, in document order.
		if strings.Join(md.ACSURLs, " ") != "https://sp.test/acs https://sp.test/acs2" {
			t.Fatalf("ACS URLs: %v", md.ACSURLs)
		}
		if md.NameIDFormat != NameIDPersistent {
			t.Fatalf("NameIDFormat: %q", md.NameIDFormat)
		}
		same(t, md.Certificate, a.cert)
		same(t, md.EncryptionCert, b.cert)
		// HTTP-Redirect is preferred for logout even when POST is listed first.
		if md.SLOURL != "https://sp.test/slo-redirect" || md.SLOBinding != BindingRedirect {
			t.Fatalf("SLO: %q %q", md.SLOURL, md.SLOBinding)
		}
	})
	t.Run("minimal", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		if md.EntityID != "sp" || md.SignsRequest || md.WantsSignedAssert || md.Certificate != "" || md.EncryptionCert != "" ||
			md.NameIDFormat != "" || md.SLOURL != "" || md.SLOBinding != "" || len(md.ACSURLs) != 1 {
			t.Fatalf("minimal: %+v", md)
		}
	})
	t.Run("unlabelled_key_serves_both_uses", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, keyDescriptor("", b64(a.der))+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		same(t, md.Certificate, a.cert)
		same(t, md.EncryptionCert, a.cert)
	})
	t.Run("signing_only", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, keyDescriptor("signing", b64(a.der))+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		same(t, md.Certificate, a.cert)
		if md.EncryptionCert != "" {
			t.Fatal("a signing-only key was used for encryption")
		}
	})
	t.Run("encryption_only", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, keyDescriptor("encryption", b64(a.der))+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		same(t, md.EncryptionCert, a.cert)
		if md.Certificate != "" {
			t.Fatal("an encryption-only key was used for signing")
		}
	})
	t.Run("first_key_of_each_use_wins", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``,
			keyDescriptor("encryption", b64(b.der))+keyDescriptor("signing", b64(a.der))+keyDescriptor("signing", b64(b.der))+
				keyDescriptor("", b64(a.der))+keyDescriptor("encryption", b64(a.der))+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		same(t, md.Certificate, a.cert)
		same(t, md.EncryptionCert, b.cert)
	})
	t.Run("empty_and_undecodable_certificates_are_skipped", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``,
			keyDescriptor("signing", "  \n ")+keyDescriptor("signing", "!!! not base64 !!!")+keyDescriptor("signing", b64(a.der))+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		same(t, md.Certificate, a.cert)
		if md.EncryptionCert != "" {
			t.Fatalf("EncryptionCert: %q", md.EncryptionCert)
		}
		md, err = ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``, keyDescriptor("", "!!! not base64 !!!")+acsPOST)))
		if err != nil || md.Certificate != "" || md.EncryptionCert != "" {
			t.Fatalf("bad base64 only: %+v %v", md, err)
		}
	})
	t.Run("slo_post_fallback", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``,
			`<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.test/slo-soap"/>`+
				`<md:SingleLogoutService Binding="`+BindingRedirect+`" Location=""/>`+
				`<md:SingleLogoutService Binding="`+BindingPOST+`" Location="https://sp.test/slo-post"/>`+
				`<md:SingleLogoutService Binding="`+BindingPOST+`" Location="https://sp.test/slo-post2"/>`+acsPOST)))
		if err != nil {
			t.Fatal(err)
		}
		if md.SLOURL != "https://sp.test/slo-post" || md.SLOBinding != BindingPOST {
			t.Fatalf("SLO: %q %q", md.SLOURL, md.SLOBinding)
		}
	})
	t.Run("slo_unsupported_binding_only", func(t *testing.T) {
		md, err := ParseSPMetadata([]byte(spMetadata(`entityID="sp"`, ``,
			`<md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:SOAP" Location="https://sp.test/slo-soap"/>`+acsPOST)))
		if err != nil || md.SLOURL != "" || md.SLOBinding != "" {
			t.Fatalf("SOAP-only SLO: %+v %v", md, err)
		}
	})
	t.Run("default_namespace", func(t *testing.T) {
		x := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="sp-default"><SPSSODescriptor AuthnRequestsSigned="1">` +
			`<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>` + b64(a.der) + `</X509Certificate></X509Data></KeyInfo></KeyDescriptor>` +
			`<AssertionConsumerService Binding="` + BindingPOST + `" Location="https://sp.test/acs"/></SPSSODescriptor></EntityDescriptor>`
		md, err := ParseSPMetadata([]byte(x))
		if err != nil || md.EntityID != "sp-default" || !md.SignsRequest {
			t.Fatalf("%+v %v", md, err)
		}
		same(t, md.Certificate, a.cert)
	})
}

func TestParseSPMetadataErrors(t *testing.T) {
	cases := []struct{ name, xml, want string }{
		{"not_xml", `nope`, "invalid metadata"},
		{"truncated", `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="sp">`, "invalid metadata"},
		{"doctype", `<!DOCTYPE x [<!ELEMENT x ANY>]>` + spMetadata(`entityID="sp"`, ``, acsPOST), "DTDs are not allowed"},
		{"entity", strings.Replace(spMetadata(`entityID="sp"`, ``, acsPOST), "<md:SPSSODescriptor", `<!ENTITY x "y"><md:SPSSODescriptor`, 1), "DTDs are not allowed"},
		{"no_entity_id", spMetadata(``, ``, acsPOST), "no entityID or SPSSODescriptor"},
		{"empty_entity_id", spMetadata(`entityID=""`, ``, acsPOST), "no entityID or SPSSODescriptor"},
		{"idp_metadata", IdPMetadata("idp", "https://idp/sso", "", []byte("x")), "no entityID or SPSSODescriptor"},
		{"descriptor_wrong_namespace", `<EntityDescriptor entityID="sp"><SPSSODescriptor><AssertionConsumerService Binding="` + BindingPOST + `" Location="https://sp/acs"/></SPSSODescriptor></EntityDescriptor>`, "no entityID or SPSSODescriptor"},
		{"no_acs", spMetadata(`entityID="sp"`, ``, ``), "no HTTP-POST AssertionConsumerService"},
		{"no_post_acs", spMetadata(`entityID="sp"`, ``, acsArtifact+`<md:AssertionConsumerService Binding="`+BindingRedirect+`" Location="https://sp.test/acs"/>`), "no HTTP-POST AssertionConsumerService"},
		{"post_acs_without_location", spMetadata(`entityID="sp"`, ``, `<md:AssertionConsumerService Binding="`+BindingPOST+`"/>`), "no HTTP-POST AssertionConsumerService"},
		{"bad_boolean", spMetadata(`entityID="sp"`, `AuthnRequestsSigned="sometimes"`, acsPOST), "invalid metadata"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			md, err := ParseSPMetadata([]byte(c.xml))
			wantErr(t, err, c.want)
			if md != nil {
				t.Fatalf("metadata returned together with an error: %+v", md)
			}
		})
	}
}

// The shorter forms of IdPMetadataFull the tests use.

// IdPMetadata returns the IdP EntityDescriptor XML, with one signing
// KeyDescriptor per certificate, in the order given (current key first).
func IdPMetadata(entityID, ssoURL, sloURL string, certDERs ...[]byte) string {
	return IdPMetadataWithEncryption(entityID, ssoURL, sloURL, nil, certDERs...)
}

// IdPMetadataWithEncryption is IdPMetadata with, when encCertDER is set, a
// KeyDescriptor use="encryption" for that certificate after the signing
// ones, listing the algorithms the IdP decrypts (DecryptNameID).
func IdPMetadataWithEncryption(entityID, ssoURL, sloURL string, encCertDER []byte, certDERs ...[]byte) string {
	return IdPMetadataFull(entityID, ssoURL, sloURL, "", encCertDER, certDERs...)
}
