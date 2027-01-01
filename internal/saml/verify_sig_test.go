package saml

import (
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"slices"
	"strings"
	"testing"
)

// sigDoc builds a signed LogoutRequest by hand: the canonical forms that get
// digested and signed are written out literally here and signed with the
// standard library, so nothing of the package's own canonicalizer or signer
// is involved in producing the message.
type sigDoc struct {
	siC14N    string // CanonicalizationMethod (default exc-c14n)
	sigAlg    string // SignatureMethod (default rsa-sha256)
	digestAlg string // DigestMethod (default sha256)
	// transforms is the canonical content of ds:Transforms. Default:
	// enveloped-signature + exc-c14n.
	transforms string
	noRefC14N  bool   // only list the enveloped-signature transform
	keyInfo    string // optional ds:KeyInfo element appended to the signature
}

const (
	sigDocOpen   = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_x1" Version="2.0">`
	sigDocIssuer = `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">http://sp.test</saml:Issuer>`
	sigDocRest   = `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">alice</saml:NameID></samlp:LogoutRequest>`
	// The message is written so that its canonical form (inclusive and
	// exclusive alike) is the message itself without the signature.
	sigDocCanonical = sigDocOpen + sigDocIssuer + sigDocRest

	algEnvelopedT = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	algExcT       = "http://www.w3.org/2001/10/xml-exc-c14n#"
	algIncT       = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	algSHA256T    = "http://www.w3.org/2001/04/xmlenc#sha256"
	algRSA256T    = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	dsNS          = "http://www.w3.org/2000/09/xmldsig#"
)

func (d sigDoc) build(t testing.TB, signer crypto.Signer) string {
	t.Helper()
	if d.siC14N == "" {
		d.siC14N = algExcT
	}
	if d.sigAlg == "" {
		d.sigAlg = algRSA256T
	}
	if d.digestAlg == "" {
		d.digestAlg = algSHA256T
	}
	if d.transforms == "" {
		d.transforms = `<ds:Transform Algorithm="` + algEnvelopedT + `"></ds:Transform>`
		if !d.noRefC14N {
			d.transforms += `<ds:Transform Algorithm="` + algExcT + `"></ds:Transform>`
		}
	}
	newHash := testDigests[d.digestAlg]
	if newHash == nil {
		t.Fatalf("test bug: no digest for %q", d.digestAlg)
	}
	h := newHash()
	h.Write([]byte(sigDocCanonical))
	inner := `<ds:CanonicalizationMethod Algorithm="` + d.siC14N + `"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="` + d.sigAlg + `"></ds:SignatureMethod>` +
		`<ds:Reference URI="#_x1"><ds:Transforms>` + d.transforms + `</ds:Transforms>` +
		`<ds:DigestMethod Algorithm="` + d.digestAlg + `"></ds:DigestMethod>` +
		`<ds:DigestValue>` + b64(h.Sum(nil)) + `</ds:DigestValue></ds:Reference></ds:SignedInfo>`
	// Canonical SignedInfo: exclusive renders only ds; inclusive also
	// inherits samlp from the root.
	canonicalSI := `<ds:SignedInfo xmlns:ds="` + dsNS + `">` + inner
	if strings.HasPrefix(d.siC14N, algIncT) {
		canonicalSI = `<ds:SignedInfo xmlns:ds="` + dsNS + `" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">` + inner
	}
	sig := rawSign(t, d.sigAlg, signer, []byte(canonicalSI))
	return sigDocOpen + sigDocIssuer +
		`<ds:Signature xmlns:ds="` + dsNS + `"><ds:SignedInfo>` + inner +
		`<ds:SignatureValue>` + b64(sig) + `</ds:SignatureValue>` + d.keyInfo + `</ds:Signature>` +
		sigDocRest
}

// Spec: saml / Supported algorithms
func TestVerifyHandSignedAlgorithms(t *testing.T) {
	r := rsaID(t, 0)
	p256, c256 := ecID(t, elliptic.P256())
	p384, c384 := ecID(t, elliptic.P384())
	p521, c521 := ecID(t, elliptic.P521())
	type signerCert struct {
		s crypto.Signer
		c *x509.Certificate
	}
	sigAlgs := map[string]signerCert{
		AlgRSASHA1:     {r.key, r.cert},
		AlgRSASHA256:   {r.key, r.cert},
		AlgRSASHA512:   {r.key, r.cert},
		AlgECDSASHA256: {p256, c256},
		AlgECDSASHA384: {p384, c384},
		AlgECDSASHA512: {p521, c521},
	}
	digests := []string{AlgDigestSHA1, AlgDigestSHA2, AlgDigestSHA384, AlgDigestSHA512}
	c14ns := []string{ExcC14N, ExcC14NWithComment, C14N10, C14N10WithComments}
	_, wrongEC := ecID(t, elliptic.P256())
	i := 0
	for sigAlg, sc := range sigAlgs {
		for _, dig := range digests {
			c14n := c14ns[i%len(c14ns)]
			i++
			name := sigAlg[strings.LastIndexAny(sigAlg, "#")+1:] + "/" + dig[strings.LastIndexAny(dig, "#")+1:]
			t.Run(name, func(t *testing.T) {
				doc := sigDoc{sigAlg: sigAlg, digestAlg: dig, siC14N: c14n}.build(t, sc.s)
				if err := VerifyXMLSignature([]byte(doc), sc.c); err != nil {
					t.Fatalf("valid signature rejected (%s): %v", c14n, err)
				}
				wantErr(t, VerifyXMLSignature([]byte(replaceOnce(t, doc, ">alice<", ">mallory<")), sc.c), "digest mismatch")
				// A different key of either type must not verify it.
				if err := VerifyXMLSignature([]byte(doc), rsaID(t, 1).cert); err == nil {
					t.Fatal("other RSA key accepted")
				}
				if err := VerifyXMLSignature([]byte(doc), wrongEC); err == nil {
					t.Fatal("other EC key accepted")
				}
			})
		}
	}
}

// Without a canonicalization transform the reference is canonicalized with
// inclusive C14N 1.0 (the XML-DSig default).
func TestVerifyDefaultReferenceCanonicalization(t *testing.T) {
	r := rsaID(t, 0)
	doc := sigDoc{noRefC14N: true}.build(t, r.key)
	if err := VerifyXMLSignature([]byte(doc), r.cert); err != nil {
		t.Fatal(err)
	}
	doc = sigDoc{transforms: `<ds:Transform Algorithm="` + algEnvelopedT + `"></ds:Transform><ds:Transform Algorithm="` + algIncT + `#WithComments"></ds:Transform>`}.build(t, r.key)
	if err := VerifyXMLSignature([]byte(doc), r.cert); err != nil {
		t.Fatal(err)
	}
	// Comments are never part of a "#id" reference, whatever the transform
	// says, and whitespace between elements is.
	withComment := replaceOnce(t, doc, sigDocRest, "<!-- note -->"+sigDocRest)
	if err := VerifyXMLSignature([]byte(withComment), r.cert); err != nil {
		t.Fatalf("comment changed the digest: %v", err)
	}
	wantErr(t, VerifyXMLSignature([]byte(replaceOnce(t, doc, sigDocRest, " "+sigDocRest)), r.cert), "digest mismatch")
}

func TestVerifyRejections(t *testing.T) {
	r := rsaID(t, 0)
	ecKey, ecCert := ecID(t, elliptic.P256())
	good := sigDoc{}.build(t, r.key)
	if err := VerifyXMLSignature([]byte(good), r.cert); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	sig := between(good, "<ds:Signature ", "</ds:Signature>")
	si := between(good, "<ds:SignedInfo>", "</ds:SignedInfo>")
	sv := between(good, "<ds:SignatureValue>", "</ds:SignatureValue>")
	ref := between(good, "<ds:Reference ", "</ds:Reference>")
	if sig == "" || si == "" || sv == "" || ref == "" {
		t.Fatal("test bug: could not locate signature parts")
	}
	enveloped := `<ds:Transform Algorithm="` + algEnvelopedT + `"></ds:Transform>`
	excT := `<ds:Transform Algorithm="` + algExcT + `"></ds:Transform>`

	cases := []struct {
		name string
		doc  string
		cert *x509.Certificate
		want string
	}{
		// Spec: saml / Signed content changed
		{"content_changed", replaceOnce(t, good, ">alice<", ">mallory<"), r.cert, "digest mismatch"},
		{"attribute_added_to_root", replaceOnce(t, good, ` Version="2.0">`, ` Version="2.0" Destination="http://evil">`), r.cert, "digest mismatch"},
		{"element_appended", replaceOnce(t, good, "</samlp:LogoutRequest>", "<samlp:SessionIndex>s</samlp:SessionIndex></samlp:LogoutRequest>"), r.cert, "digest mismatch"},
		{"digest_value_changed", replaceOnce(t, good, "<ds:DigestValue>", "<ds:DigestValue>AAAA"), r.cert, "digest mismatch"},
		{"digest_value_not_base64", replaceOnce(t, good, "<ds:DigestValue>", "<ds:DigestValue>!!"), r.cert, "DigestValue is not base64"},
		// SignedInfo edited without touching the digested content.
		{"signedinfo_attribute_added", replaceOnce(t, good, `<ds:Reference URI="#_x1">`, `<ds:Reference Type="x" URI="#_x1">`), r.cert, "invalid signature"},
		{"signedinfo_whitespace_added", replaceOnce(t, good, `<ds:Reference URI=`, ` <ds:Reference URI=`), r.cert, "invalid signature"},
		{"signature_value_changed", replaceOnce(t, good, "<ds:SignatureValue>", "<ds:SignatureValue>AAAA"), r.cert, "invalid signature"},
		{"signature_value_empty", replaceOnce(t, good, sv, "<ds:SignatureValue></ds:SignatureValue>"), r.cert, "invalid signature"},
		{"signature_value_not_base64", replaceOnce(t, good, "<ds:SignatureValue>", "<ds:SignatureValue>!!"), r.cert, "SignatureValue is not base64"},
		{"wrong_key", good, rsaID(t, 1).cert, "invalid signature"},
		{"rsa_signature_ec_certificate", good, ecCert, "no RSA key"},
		// Spec: saml / Signed message, no certificate registered
		{"no_certificate", good, nil, "no certificate is configured"},

		// Spec: saml / Signature wrapping
		{"reference_other_id", replaceOnce(t, good, `URI="#_x1"`, `URI="#_other"`), r.cert, `signature references "#_other"`},
		{"reference_empty_uri", replaceOnce(t, good, `URI="#_x1"`, `URI=""`), r.cert, `signature references ""`},
		{"reference_without_uri", replaceOnce(t, good, ` URI="#_x1"`, ``), r.cert, "signature references"},
		{"root_without_id", replaceOnce(t, good, ` ID="_x1"`, ``), r.cert, "signed element has no ID"},
		{"root_empty_id", replaceOnce(t, good, ` ID="_x1"`, ` ID=""`), r.cert, "signed element has no ID"},
		// Spec: saml / Duplicate ID
		{"duplicate_id", replaceOnce(t, good, "<saml:NameID ", `<saml:NameID ID="_x1" `), r.cert, `ID "_x1" appears 2 times`},
		{"duplicate_id_other_spelling", replaceOnce(t, good, "<saml:NameID ", `<saml:NameID Id="_x1" `), r.cert, `ID "_x1" appears 2 times`},
		{"duplicate_id_inside_signature", replaceOnce(t, good, "<ds:SignatureValue>", `<ds:SignatureValue id="_x1">`), r.cert, `ID "_x1" appears 2 times`},
		// Spec: saml / Malformed signature structure
		{"two_signatures", replaceOnce(t, good, sig, sig+sig), r.cert, "more than one Signature"},

		{"unsupported_canonicalization", replaceOnce(t, good, `<ds:CanonicalizationMethod Algorithm="`+algExcT+`">`, `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11">`), r.cert, "unsupported canonicalization"},
		{"missing_canonicalization_algorithm", replaceOnce(t, good, `<ds:CanonicalizationMethod Algorithm="`+algExcT+`">`, `<ds:CanonicalizationMethod>`), r.cert, "unsupported canonicalization"},
		// Spec: saml / Unsupported algorithm
		{"unsupported_signature_algorithm", replaceOnce(t, good, algRSA256T, "http://www.w3.org/2001/04/xmldsig-more#rsa-md5"), r.cert, "unsupported signature algorithm"},
		{"hmac_signature_algorithm", replaceOnce(t, good, algRSA256T, "http://www.w3.org/2000/09/xmldsig#hmac-sha1"), r.cert, "unsupported signature algorithm"},
		{"unsupported_digest", replaceOnce(t, good, `<ds:DigestMethod Algorithm="`+algSHA256T+`">`, `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#md5">`), r.cert, "unsupported digest"},
		{"unsupported_transform", replaceOnce(t, good, excT, `<ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"></ds:Transform>`), r.cert, "unsupported transform"},
		{"transform_without_algorithm", replaceOnce(t, good, excT, `<ds:Transform></ds:Transform>`), r.cert, "unsupported transform"},
		{"no_enveloped_transform", replaceOnce(t, good, enveloped, ``), r.cert, "must use the enveloped-signature transform"},
		{"no_transforms", replaceOnce(t, good, "<ds:Transforms>"+enveloped+excT+"</ds:Transforms>", ``), r.cert, "must use the enveloped-signature transform"},
		{"two_transforms_elements", replaceOnce(t, good, "<ds:Transforms>", "<ds:Transforms></ds:Transforms><ds:Transforms>"), r.cert, "multiple Transforms elements"},

		// Spec: saml / Malformed signature structure
		{"no_signedinfo", replaceOnce(t, good, si, ``), r.cert, "expected exactly one SignedInfo in Signature, found 0"},
		{"two_signedinfo", replaceOnce(t, good, si, si+si), r.cert, "expected exactly one SignedInfo in Signature, found 2"},
		{"no_signaturevalue", replaceOnce(t, good, sv, ``), r.cert, "expected exactly one SignatureValue"},
		{"no_canonicalizationmethod", replaceOnce(t, good, `<ds:CanonicalizationMethod Algorithm="`+algExcT+`"></ds:CanonicalizationMethod>`, ``), r.cert, "expected exactly one CanonicalizationMethod"},
		{"no_signaturemethod", replaceOnce(t, good, `<ds:SignatureMethod Algorithm="`+algRSA256T+`"></ds:SignatureMethod>`, ``), r.cert, "expected exactly one SignatureMethod"},
		{"no_reference", replaceOnce(t, good, ref, ``), r.cert, "expected exactly one Reference in SignedInfo, found 0"},
		{"two_references", replaceOnce(t, good, ref, ref+ref), r.cert, "expected exactly one Reference in SignedInfo, found 2"},
		{"no_digestmethod", replaceOnce(t, good, `<ds:DigestMethod Algorithm="`+algSHA256T+`"></ds:DigestMethod>`, ``), r.cert, "expected exactly one DigestMethod"},
		{"no_digestvalue", replaceOnce(t, good, between(good, "<ds:DigestValue>", "</ds:DigestValue>"), ``), r.cert, "expected exactly one DigestValue"},
		// SignedInfo in the wrong namespace is not a SignedInfo.
		{"signedinfo_wrong_namespace", strings.ReplaceAll(good, "ds:SignedInfo", "samlp:SignedInfo"), r.cert, "expected exactly one SignedInfo"},

		{"ecdsa_algorithm_rsa_certificate", sigDoc{sigAlg: AlgECDSASHA256}.build(t, ecKey), r.cert, "no EC key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := VerifyXMLSignature([]byte(c.doc), c.cert)
			wantErr(t, err, c.want)
			if errors.Is(err, ErrNotSigned) {
				t.Fatal("a broken signature must not be reported as an unsigned message")
			}
		})
	}
}

func TestVerifyECDSASignatureEncoding(t *testing.T) {
	k, cert := ecID(t, elliptic.P256())
	good := sigDoc{sigAlg: AlgECDSASHA256}.build(t, k)
	if err := VerifyXMLSignature([]byte(good), cert); err != nil {
		t.Fatal(err)
	}
	sv := between(good, "<ds:SignatureValue>", "</ds:SignatureValue>")
	// 63 bytes: not r||s.
	wantErr(t, VerifyXMLSignature([]byte(replaceOnce(t, good, sv, "<ds:SignatureValue>"+b64(make([]byte, 63))+"</ds:SignatureValue>")), cert), "invalid signature")
	wantErr(t, VerifyXMLSignature([]byte(replaceOnce(t, good, sv, "<ds:SignatureValue></ds:SignatureValue>")), cert), "invalid signature")
	// r = s = 0 must not verify.
	wantErr(t, VerifyXMLSignature([]byte(replaceOnce(t, good, sv, "<ds:SignatureValue>"+b64(make([]byte, 64))+"</ds:SignatureValue>")), cert), "invalid signature")
	// Whitespace inside base64 values is tolerated (SPs wrap long lines).
	wrapped := replaceOnce(t, good, sv, strings.Replace(sv, ">", ">\n  ", 1)[:40]+"\n"+strings.Replace(sv, ">", ">\n  ", 1)[40:])
	if err := VerifyXMLSignature([]byte(wrapped), cert); err != nil {
		t.Fatalf("wrapped SignatureValue rejected: %v", err)
	}
}

// The verification key always comes from the configured certificate: a
// message signed by an attacker that carries the attacker's certificate in
// KeyInfo must fail.
// Spec: saml / Key in the message is ignored
func TestVerifyIgnoresKeyInfo(t *testing.T) {
	sp, attacker := rsaID(t, 0), rsaID(t, 1)
	keyInfo := `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64(attacker.der) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`
	doc := sigDoc{keyInfo: keyInfo}.build(t, attacker.key)
	wantErr(t, VerifyXMLSignature([]byte(doc), sp.cert), "invalid signature")
	// Sanity: the message itself is well-formed and verifies with its own key.
	if err := VerifyXMLSignature([]byte(doc), attacker.cert); err != nil {
		t.Fatal(err)
	}
}

// Only a Signature that is a direct child of the root counts. A signature
// placed anywhere else leaves the message unsigned, which the caller rejects
// when signed requests are required.
// Spec: saml / Signature wrapping
func TestVerifySignatureMustBeChildOfRoot(t *testing.T) {
	r := rsaID(t, 0)
	good := sigDoc{}.build(t, r.key)
	sig := between(good, "<ds:Signature ", "</ds:Signature>")
	nested := replaceOnce(t, good, sig, "<samlp:Extensions>"+sig+"</samlp:Extensions>")
	if err := VerifyXMLSignature([]byte(nested), r.cert); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("nested signature: want ErrNotSigned, got %v", err)
	}
	// A signed message wrapped in a new, unsigned root.
	wrapped := `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_evil" Version="2.0"><samlp:Extensions>` + good + `</samlp:Extensions></samlp:LogoutRequest>`
	if err := VerifyXMLSignature([]byte(wrapped), r.cert); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("wrapped message: want ErrNotSigned, got %v", err)
	}
	// A Signature element in another namespace is not a signature.
	other := strings.ReplaceAll(good, `xmlns:ds="`+dsNS+`"`, `xmlns:ds="urn:not-dsig"`)
	if err := VerifyXMLSignature([]byte(other), r.cert); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("foreign namespace: want ErrNotSigned, got %v", err)
	}
	// Unsigned messages report ErrNotSigned even without a certificate.
	if err := VerifyXMLSignature([]byte(sigDocCanonical), nil); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("unsigned: %v", err)
	}
}

func TestDigestHash(t *testing.T) {
	for alg, newHash := range testDigests {
		h, err := digestHash(alg)
		if newHash == nil {
			if err == nil || !strings.Contains(err.Error(), "unsupported digest") {
				t.Errorf("%s: want unsupported, got %v", alg, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", alg, err)
			continue
		}
		want := newHash()
		h.Write([]byte("abc"))
		want.Write([]byte("abc"))
		if string(h.Sum(nil)) != string(want.Sum(nil)) {
			t.Errorf("%s: wrong hash function", alg)
		}
	}
}

func TestSignRequiresID(t *testing.T) {
	r := rsaID(t, 0)
	n := El("samlp:LogoutRequest").Add(El("saml:Issuer").T("x"))
	wantErr(t, Sign(n, r.key, r.der), "no ID")
	if len(n.Children) != 1 {
		t.Fatal("a failed Sign modified the element")
	}
	n = El("samlp:LogoutRequest", "ID", "_1").Add(El("saml:Issuer").T("x"))
	if err := Sign(n, brokenRSAKey(t), r.der); err == nil {
		t.Fatal("signing with an unusable key succeeded")
	}
	if slices.ContainsFunc(n.Children, func(c *Node) bool { return c.Name == "ds:Signature" }) {
		t.Fatal("a failed Sign inserted a signature")
	}
}

// Sign puts the signature directly after the Issuer (or first, when there is
// none), embeds the certificate, and the result verifies independently.
func TestSignPlacementAndContent(t *testing.T) {
	r := rsaID(t, 0)
	n := El("samlp:LogoutResponse", "ID", "_r1", "Version", "2.0").Add(
		El("saml:Issuer").T("http://idp"),
		El("samlp:Status").Add(El("samlp:StatusCode", "Value", StatusSuccess)),
	)
	if err := Sign(n, r.key, r.der); err != nil {
		t.Fatal(err)
	}
	if len(n.Children) != 3 || n.Children[0].Name != "saml:Issuer" || n.Children[1].Name != "ds:Signature" || n.Children[2].Name != "samlp:Status" {
		t.Fatalf("children: %v %v %v", n.Children[0].Name, n.Children[1].Name, n.Children[2].Name)
	}
	x := n.Canonical()
	if err := checkBuiltSignature(x, &r.key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := checkBuiltSignature(x, &rsaID(t, 1).key.PublicKey); err == nil {
		t.Fatal("verified with the wrong key")
	}
	if !strings.Contains(x, "<ds:X509Certificate>"+b64(r.der)+"</ds:X509Certificate>") {
		t.Fatal("certificate not embedded")
	}
	for _, alg := range []string{
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">`,
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256">`,
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">`,
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature">`,
	} {
		if !strings.Contains(x, alg) {
			t.Errorf("missing %s", alg)
		}
	}
	if err := VerifyXMLSignature([]byte(x), r.cert); err != nil {
		t.Fatal(err)
	}

	noIssuer := El("samlp:LogoutResponse", "ID", "_r2").Add(El("samlp:Status"))
	if err := Sign(noIssuer, r.key, r.der); err != nil {
		t.Fatal(err)
	}
	if noIssuer.Children[0].Name != "ds:Signature" || noIssuer.Children[1].Name != "samlp:Status" {
		t.Fatal("signature not first when there is no Issuer")
	}
	if err := checkBuiltSignature(noIssuer.Canonical(), &r.key.PublicKey); err != nil {
		t.Fatal(err)
	}
	empty := El("samlp:LogoutResponse", "ID", "_r3")
	if err := Sign(empty, r.key, r.der); err != nil || len(empty.Children) != 1 {
		t.Fatalf("empty element: %v", err)
	}
}

// Text and attribute values needing escaping survive a sign/verify round
// trip through the real canonicalizer.
func TestSignVerifyEscaping(t *testing.T) {
	r := rsaID(t, 0)
	n := El("samlp:LogoutRequest", "ID", "_e1", "Destination", "http://sp/slo?a=1&b=\"2\"<\t\n\r").Add(
		El("saml:Issuer").T("http://idp"),
		El("saml:NameID", "Format", NameIDUnspecified).T("a&b <c> \"d\" \r\n é ✓"),
	)
	if err := Sign(n, r.key, r.der); err != nil {
		t.Fatal(err)
	}
	x := n.Canonical()
	if err := VerifyXMLSignature([]byte(x), r.cert); err != nil {
		t.Fatal(err)
	}
	if err := checkBuiltSignature(x, &r.key.PublicKey); err != nil {
		t.Fatal(err)
	}
	req, err := ParseLogoutRequest([]byte(x))
	if err != nil {
		t.Fatal(err)
	}
	if req.Destination != "http://sp/slo?a=1&b=\"2\"<\t\n\r" {
		t.Fatalf("Destination round trip: %q", req.Destination)
	}
}

// XML attribute-value normalization turns a literal tab or line break inside
// an attribute into a space before canonicalization, while the same
// characters written as character references keep their value. The want
// strings are libxml2's output (lxml, method="c14n"), identical for inclusive
// and exclusive canonicalization.
// Spec: saml / Literal tab or newline in an attribute value
// Spec: saml / Literal whitespace in every position
func TestCanonicalizeLiteralWhitespaceInAttribute(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"tab_and_newline", "<r a=\"x\ny\tz\"></r>", `<r a="x y z"></r>`},
		{"carriage_return", "<r a=\"x\ry\"></r>", `<r a="x y"></r>`},
		{"crlf_is_one_space", "<r a=\"x\r\ny\"></r>", `<r a="x y"></r>`},
		{"single_quoted_self_closing", "<r a='x\ny\t\"z'/>", `<r a="x y &quot;z"></r>`},
		{"prefixed_attribute", "<p:r xmlns:p=\"urn:p\" p:a=\"1\n2\"/>", `<p:r xmlns:p="urn:p" p:a="1 2"></p:r>`},
		// Literal whitespace and character references side by side, and text
		// content, which is not normalized.
		{"literals_and_references", "<r a=\"x\n&#10;\t&#9;\r&#13;y\"> t\n\tu <c b='1\n2'/>\n</r>",
			"<r a=\"x &#xA; &#x9; &#xD;y\"> t\n\tu <c b=\"1 2\"></c>\n</r>"},
		// Characters that look like markup inside values, and quotes in a comment.
		{"markup_lookalikes", "<r a=\"x>\ny\" b=\"q\"><!-- \"\n --><c d=\"=\n'\"/></r>", `<r a="x> y" b="q"><c d="= '"></c></r>`},
		{"text_is_untouched", "<r>\"a\n\tb\"<c/>'\n'</r>", "<r>\"a\n\tb\"<c></c>'\n'</r>"},
	} {
		root, err := parseTree([]byte(c.in))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		for _, alg := range []string{C14N10, ExcC14N} {
			m, _ := modeFor(alg, "")
			if got := string(canonicalize(root, nil, m)); got != c.want {
				t.Errorf("%s (%s):\n got %q\nwant %q (libxml2)", c.name, alg, got, c.want)
			}
		}
	}
}

// The parser finds a start tag's raw bytes between the decoder's input
// offsets before and after the token. This pins that assumption down.
func TestStartTagOffsets(t *testing.T) {
	doc := "<?xml version=\"1.0\"?>\n<!-- c --><r a=\"1\">text<s/><t  b = '2'\n c=\"3\" />tail<u></u></r>"
	want := []string{`<r a="1">`, `<s/>`, "<t  b = '2'\n c=\"3\" />", `<u>`}
	d := xml.NewDecoder(strings.NewReader(doc))
	var got []string
	for {
		start := d.InputOffset()
		tok, err := d.RawToken()
		if err != nil {
			break
		}
		if _, ok := tok.(xml.StartElement); ok {
			got = append(got, doc[start:d.InputOffset()])
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("start tags by offset:\n got %q\nwant %q", got, want)
	}
}

// A line feed written as a character reference and a literal line feed are
// different values (the literal one is a space), so swapping one for the
// other in signed content must break the signature.
// Spec: saml / Reference swapped for a literal after signing
func TestVerifyReferenceSwappedForLiteral(t *testing.T) {
	r := rsaID(t, 0)
	n := El("samlp:LogoutRequest", "ID", "_w1", "Destination", "http://sp/slo?a=1\n&b=2\t3").Add(
		El("saml:Issuer").T("http://idp"),
	)
	if err := Sign(n, r.key, r.der); err != nil {
		t.Fatal(err)
	}
	x := n.Canonical()
	if !strings.Contains(x, "a=1&#xA;&amp;b=2&#x9;3") {
		t.Fatalf("test bug: no character references in %s", x)
	}
	// Spec: saml / Whitespace written as a character reference
	if err := VerifyXMLSignature([]byte(x), r.cert); err != nil {
		t.Fatalf("message with character references: %v", err)
	}
	for ref, literal := range map[string]string{"&#xA;": "\n", "&#x9;": "\t"} {
		swapped := strings.Replace(x, ref, literal, 1)
		if err := VerifyXMLSignature([]byte(swapped), r.cert); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Errorf("%s replaced by a literal: %v", ref, err)
		}
	}
	// And the other way round: signed with a space, delivered with a line break.
	m := El("samlp:LogoutRequest", "ID", "_w2", "Destination", "http://sp/slo?a=1 2").Add(El("saml:Issuer").T("http://idp"))
	if err := Sign(m, r.key, r.der); err != nil {
		t.Fatal(err)
	}
	wrapped := strings.Replace(m.Canonical(), "a=1 2", "a=1\r\n2", 1)
	if err := VerifyXMLSignature([]byte(wrapped), r.cert); err != nil {
		t.Errorf("value wrapped onto two lines after signing a space: %v", err)
	}
}

// normalizedAttrs refuses rather than guesses when the tag it is given is not
// the tag the decoder returned.
func TestNormalizedAttrsFailsClosed(t *testing.T) {
	tag := []byte("<r a=\"1\n2\">")
	tok := xml.StartElement{Name: xml.Name{Local: "r"}, Attr: []xml.Attr{{Name: xml.Name{Local: "a"}, Value: "1\n2"}}}
	if got, err := normalizedAttrs(tag, 0, int64(len(tag)), tok); err != nil || len(got) != 1 || got[0].Value != "1 2" {
		t.Fatalf("matching tag: %v %v", got, err)
	}
	other := tok
	other.Name.Local = "s"
	renamed := tok
	renamed.Attr = []xml.Attr{{Name: xml.Name{Local: "b"}, Value: "1\n2"}}
	fewer := tok
	fewer.Attr = nil
	for name, c := range map[string]struct {
		data       []byte
		start, end int64
		tok        xml.StartElement
	}{
		"offsets reversed":     {tag, 5, 2, tok},
		"offsets out of range": {tag, 0, 99, tok},
		"negative offset":      {tag, -1, 4, tok},
		"not at a tag":         {tag, 1, int64(len(tag)), tok},
		"not ending in a tag":  {tag, 0, int64(len(tag)) - 1, tok},
		"another element":      {tag, 0, int64(len(tag)), other},
		"another attribute":    {tag, 0, int64(len(tag)), renamed},
		"attribute count":      {tag, 0, int64(len(tag)), fewer},
		"not a start tag":      {[]byte("<!--\n-->"), 0, 8, tok},
		"more than one token":  {[]byte("<r a=\"1\n2\"/><x>"), 0, 15, tok},
	} {
		if got, err := normalizedAttrs(c.data, c.start, c.end, c.tok); err == nil {
			t.Errorf("%s: accepted, %v", name, got)
		}
	}
}
