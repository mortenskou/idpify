package saml

import (
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
)

// decryptWrapped decrypts one saml:<wrapper> element (EncryptedID,
// EncryptedAttribute) with the independent standard-library decrypter. The
// element has the same shape as EncryptedAssertion, so it is read through
// the same struct under that name.
func decryptWrapped(t testing.TB, element, wrapper string, sp rsaIdentity) (string, *parsedEncrypted) {
	t.Helper()
	if !strings.HasPrefix(element, "<saml:"+wrapper) {
		t.Fatalf("not a saml:%s: %.80s", wrapper, element)
	}
	renamed := strings.ReplaceAll(element, "saml:"+wrapper, "saml:EncryptedAssertion")
	if !strings.HasPrefix(renamed, `<saml:EncryptedAssertion xmlns:saml=`) {
		// Cut out of an assertion: the prefix is declared on an ancestor.
		renamed = strings.Replace(renamed, "<saml:EncryptedAssertion", `<saml:EncryptedAssertion xmlns:saml="`+NSAssertion+`"`, 1)
	}
	var e parsedEncrypted
	if err := xml.Unmarshal([]byte(renamed), &e); err != nil {
		t.Fatalf("%s: %v", wrapper, err)
	}
	if e.Data.Type != TypeElement {
		t.Fatalf("%s: EncryptedData Type %q", wrapper, e.Data.Type)
	}
	return string(stdlibDecrypt(t, &e, sp.key)), &e
}

var (
	reEncryptedID   = regexp.MustCompile(`<saml:EncryptedID[ >].*?</saml:EncryptedID>`)
	reEncryptedAttr = regexp.MustCompile(`<saml:EncryptedAttribute[ >].*?</saml:EncryptedAttribute>`)
)

// Spec: saml / Encrypted NameID
func TestEncryptedNameID(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	for _, signResponse := range []bool{false, true} {
		p := baseParams()
		p.SignResponse = signResponse
		// No attribute repeats the email address, so the NameID value has
		// nowhere else to appear.
		p.Attributes = []Attribute{{"groups", []string{"admins", "R&D <core>"}}}
		p.EncryptNameID = &Encryption{Cert: sp.cert}
		x, err := BuildResponse(p, idp.key, idp.der)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(x, "alice@example.test") || strings.Contains(x, "<saml:NameID") {
			t.Fatalf("NameID in the clear: %s", x)
		}
		a := assertionXML(t, x)
		ids := reEncryptedID.FindAllString(a, -1)
		if len(ids) != 1 || !strings.Contains(between(a, "<saml:Subject>", "</saml:Subject>"), "<saml:EncryptedID") {
			t.Fatalf("want one EncryptedID in the Subject, got %d", len(ids))
		}
		// The assertion signature covers the encrypted form.
		if err := checkBuiltSignature(a, &idp.key.PublicKey); err != nil {
			t.Fatalf("assertion signature: %v", err)
		}
		if err := VerifyXMLSignature([]byte(a), idp.cert); err != nil {
			t.Fatal(err)
		}
		if signResponse {
			if err := VerifyXMLSignature([]byte(x), idp.cert); err != nil {
				t.Fatalf("response signature: %v", err)
			}
		}
		plain, _ := decryptWrapped(t, ids[0], "EncryptedID", sp)
		want := `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="` + NameIDEmail + `">alice@example.test</saml:NameID>`
		if plain != want {
			t.Fatalf("decrypted NameID %q", plain)
		}
		// The EncryptedID sits where the NameID was: first in the Subject.
		if !strings.HasPrefix(between(a, "<saml:Subject>", "</saml:Subject>"), "<saml:Subject><saml:EncryptedID>") {
			t.Fatalf("EncryptedID is not the Subject's first child: %.120s", between(a, "<saml:Subject>", "</saml:Subject>"))
		}
	}
}

// Spec: saml / Setting off
func TestEncryptedNameIDOff(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	p := baseParams()
	p.EncryptAttributes = &Encryption{Cert: sp.cert} // something else encrypted, not the NameID
	x, err := BuildResponse(p, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	r := parseResponse(t, x)
	if r.Assertion == nil || r.Assertion.Subject.NameID.Value != "alice@example.test" || strings.Contains(x, "EncryptedID") {
		t.Fatalf("want a plain NameID and no EncryptedID: %s", x)
	}
}

var reEncKeyValue = regexp.MustCompile(`<xenc:EncryptedKey>.*?<xenc:CipherValue>([^<]+)</xenc:CipherValue>`)

// Spec: saml / Encrypted attributes
func TestEncryptedAttributes(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	plainParams := baseParams()
	plainResp, err := BuildResponse(plainParams, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	// What a provider without the setting gets: each Attribute, standalone.
	var want []string
	for _, a := range reAttribute.FindAllString(assertionXML(t, plainResp), -1) {
		want = append(want, strings.Replace(a, "<saml:Attribute ", `<saml:Attribute xmlns:saml="`+NSAssertion+`" `, 1))
	}
	if len(want) != 3 {
		t.Fatalf("test bug: %d plain attributes", len(want))
	}

	p := baseParams()
	p.EncryptAttributes = &Encryption{Cert: sp.cert}
	x, err := BuildResponse(p, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	a := assertionXML(t, x)
	stmt := between(a, "<saml:AttributeStatement>", "</saml:AttributeStatement>")
	encs := reEncryptedAttr.FindAllString(stmt, -1)
	if len(encs) != len(want) || stmt != "<saml:AttributeStatement>"+strings.Join(encs, "")+"</saml:AttributeStatement>" {
		t.Fatalf("AttributeStatement does not hold only %d EncryptedAttributes: %.300s", len(want), stmt)
	}
	for _, clear := range []string{"<saml:Attribute ", "<saml:AttributeValue", "admins", "R&amp;D", `Name="groups"`, `Name="email"`, `Name="empty"`} {
		if strings.Contains(x, clear) {
			t.Fatalf("%q in the clear", clear)
		}
	}
	// The NameID is not encrypted, so the email address still appears
	// there, but only there.
	if strings.Count(x, "alice@example.test") != 1 {
		t.Fatal("email attribute value in the clear")
	}
	// Each element has its own content key.
	keys := map[string]bool{}
	for _, e := range encs {
		m := reEncKeyValue.FindAllStringSubmatch(e, -1)
		if len(m) != 1 {
			t.Fatalf("want one EncryptedKey per EncryptedAttribute, got %d", len(m))
		}
		if keys[m[0][1]] {
			t.Fatal("two EncryptedAttributes share an encrypted key")
		}
		keys[m[0][1]] = true
	}
	for i, e := range encs {
		got, _ := decryptWrapped(t, e, "EncryptedAttribute", sp)
		if got != want[i] {
			t.Fatalf("attribute %d decrypts to %q, want %q", i, got, want[i])
		}
	}
	// Both groups are values of one attribute.
	g, _ := decryptWrapped(t, encs[1], "EncryptedAttribute", sp)
	if strings.Count(g, "<saml:AttributeValue>") != 2 || !strings.Contains(g, ">admins<") || !strings.Contains(g, ">R&amp;D &lt;core&gt;<") {
		t.Fatalf("groups attribute %q", g)
	}
	if err := VerifyXMLSignature([]byte(a), idp.cert); err != nil {
		t.Fatalf("assertion signature: %v", err)
	}
	if err := VerifyXMLSignature([]byte(x), idp.cert); err != nil {
		t.Fatalf("response signature: %v", err)
	}
}

var reAttribute = regexp.MustCompile(`<saml:Attribute .*?</saml:Attribute>`)

// Spec: saml / Attributes in the clear when off
func TestEncryptedNameIDAttributesInClear(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	p := baseParams()
	p.EncryptNameID = &Encryption{Cert: sp.cert}
	x, err := BuildResponse(p, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	r := parseResponse(t, x)
	if r.Assertion == nil || len(r.Assertion.AttributeStatements) != 1 || len(r.Assertion.AttributeStatements[0].Attributes) != 3 {
		t.Fatalf("plain attributes missing: %s", x)
	}
	if strings.Contains(x, "EncryptedAttribute") || strings.Count(x, "<xenc:EncryptedData") != 1 || len(reEncryptedID.FindAllString(x, -1)) != 1 {
		t.Fatalf("only the NameID should be encrypted: %s", x)
	}
	if r.Assertion.Subject.NameID.Value != "" {
		t.Fatal("plain NameID next to the EncryptedID")
	}
}

// Spec: saml / Nested encryption
func TestNestedEncryption(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	reData := regexp.MustCompile(`<xenc:EncryptedData[^>]*><xenc:EncryptionMethod Algorithm="([^"]+)">`)
	reKey := regexp.MustCompile(`<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="([^"]+)">`)
	for _, method := range EncryptionMethods {
		for _, transport := range KeyTransports {
			name := method[0][strings.Index(method[0], "#")+1:] + "/" + transport[0][strings.Index(transport[0], "#")+1:]
			t.Run(name, func(t *testing.T) {
				enc := &Encryption{Cert: sp.cert, Method: method[0], KeyTransport: transport[0]}
				p := baseParams()
				p.Encrypt, p.EncryptNameID, p.EncryptAttributes = enc, enc, enc
				x, err := BuildResponse(p, idp.key, idp.der)
				if err != nil {
					t.Fatal(err)
				}
				r := parseResponse(t, x)
				if r.Assertion != nil || r.Encrypted == nil || strings.Contains(x, "EncryptedID") || strings.Contains(x, "EncryptedAttribute") {
					t.Fatal("want only an EncryptedAssertion")
				}
				if err := VerifyXMLSignature([]byte(x), idp.cert); err != nil {
					t.Fatalf("response signature: %v", err)
				}
				plain, _ := decryptWrapped(t, between(x, "<saml:EncryptedAssertion", "</saml:EncryptedAssertion>"), "EncryptedAssertion", sp)
				if err := VerifyXMLSignature([]byte(plain), idp.cert); err != nil {
					t.Fatalf("decrypted assertion signature: %v", err)
				}
				if err := checkBuiltSignature(plain, &idp.key.PublicKey); err != nil {
					t.Fatal(err)
				}
				ids, attrs := reEncryptedID.FindAllString(plain, -1), reEncryptedAttr.FindAllString(plain, -1)
				if len(ids) != 1 || len(attrs) != 3 || strings.Contains(plain, "<saml:NameID") || strings.Contains(plain, "<saml:Attribute ") {
					t.Fatalf("decrypted assertion: %d EncryptedID, %d EncryptedAttribute", len(ids), len(attrs))
				}
				// Every EncryptedData and EncryptedKey, outer and inner, declares
				// the provider's algorithms.
				all := x + plain
				datas, keys := reData.FindAllStringSubmatch(all, -1), reKey.FindAllStringSubmatch(all, -1)
				if len(datas) != 1+1+3 || len(keys) != 5 {
					t.Fatalf("%d EncryptedData, %d EncryptedKey", len(datas), len(keys))
				}
				for _, d := range datas {
					if d[1] != method[0] {
						t.Fatalf("EncryptedData declares %s", d[1])
					}
				}
				for _, k := range keys {
					if k[1] != transport[0] {
						t.Fatalf("EncryptedKey declares %s", k[1])
					}
				}
				if n, _ := decryptWrapped(t, ids[0], "EncryptedID", sp); !strings.Contains(n, ">alice@example.test</saml:NameID>") {
					t.Fatalf("NameID %q", n)
				}
				for _, a := range attrs {
					if got, _ := decryptWrapped(t, a, "EncryptedAttribute", sp); !strings.HasPrefix(got, "<saml:Attribute ") {
						t.Fatalf("attribute %q", got)
					}
				}
			})
		}
	}
}

// Spec: saml / Bad signature with an encrypted NameID
func TestEncryptedNameIDBadSignatureFault(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	for _, signResponse := range []bool{false, true} {
		for _, encryptAttributes := range []bool{false, true} {
			p := baseParams()
			p.Fault, p.SignResponse = FaultBadSignature, signResponse
			p.EncryptNameID = &Encryption{Cert: sp.cert}
			if encryptAttributes {
				p.EncryptAttributes = p.EncryptNameID
			}
			x, err := BuildResponse(p, idp.key, idp.der)
			if err != nil {
				t.Fatal(err)
			}
			a := assertionXML(t, x)
			if err := VerifyXMLSignature([]byte(a), idp.cert); err == nil {
				t.Fatalf("sign response %v: assertion signature verifies despite the fault", signResponse)
			}
			if err := checkBuiltSignature(a, &idp.key.PublicKey); err == nil {
				t.Fatal("assertion signature verifies independently despite the fault")
			}
			if signResponse {
				if err := VerifyXMLSignature([]byte(x), idp.cert); err == nil {
					t.Fatal("response signature verifies despite the fault")
				}
			}
			ids := reEncryptedID.FindAllString(a, -1)
			if len(ids) != 1 {
				t.Fatal("no EncryptedID")
			}
			if n, _ := decryptWrapped(t, ids[0], "EncryptedID", sp); !strings.HasSuffix(n, ">alice@example.test</saml:NameID>") {
				t.Fatalf("EncryptedID decrypts to %q", n)
			}
			for _, e := range reEncryptedAttr.FindAllString(a, -1) {
				decryptWrapped(t, e, "EncryptedAttribute", sp)
			}
		}
	}
}

// Spec: saml / Wrong audience with encrypted identifiers
func TestEncryptedIdentifiersWrongAudienceFault(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	for _, f := range []string{FaultWrongAudience, FaultWrongIssuer, FaultExpired} {
		p := baseParams()
		p.Fault = f
		p.EncryptNameID = &Encryption{Cert: sp.cert}
		p.EncryptAttributes = p.EncryptNameID
		x, err := BuildResponse(p, idp.key, idp.der)
		if err != nil {
			t.Fatal(err)
		}
		r := parseResponse(t, x)
		if f == FaultWrongAudience && (len(r.Assertion.Conditions.Audiences) != 1 || r.Assertion.Conditions.Audiences[0] == p.Audience) {
			t.Fatalf("audience %v", r.Assertion.Conditions.Audiences)
		}
		if err := VerifyXMLSignature([]byte(assertionXML(t, x)), idp.cert); err != nil {
			t.Fatalf("%s: assertion signature: %v", f, err)
		}
		if err := VerifyXMLSignature([]byte(x), idp.cert); err != nil {
			t.Fatalf("%s: response signature: %v", f, err)
		}
	}
}

// Spec: saml / Encryption key published
func TestIdPMetadataEncryptionKey(t *testing.T) {
	cur, prev := rsaID(t, 0), rsaID(t, 1)
	x := IdPMetadataWithEncryption("idp", "https://idp.test/sso", "https://idp.test/slo", cur.der, cur.der, prev.der)
	type key struct {
		Use     string `xml:"use,attr"`
		Cert    string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		Methods []struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata EncryptionMethod"`
	}
	var md struct {
		IDP struct {
			Keys []key `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata IDPSSODescriptor"`
	}
	if err := xml.Unmarshal([]byte(x), &md); err != nil {
		t.Fatal(err)
	}
	k := md.IDP.Keys
	if len(k) != 3 || k[0].Use != "signing" || k[1].Use != "signing" || k[2].Use != "encryption" || len(k[0].Methods) != 0 {
		t.Fatalf("key descriptors: %+v", k)
	}
	if k[2].Cert != b64(cur.der) || k[0].Cert != b64(cur.der) || k[1].Cert != b64(prev.der) {
		t.Fatal("encryption certificate is not the current signing certificate")
	}
	var algs []string
	for _, m := range k[2].Methods {
		algs = append(algs, m.Algorithm)
	}
	want := []string{EncAES256GCM, EncAES128GCM, EncAES256CBC, EncAES128CBC, KeyRSAOAEPMGF1P, KeyRSAOAEP11}
	if strings.Join(algs, " ") != strings.Join(want, " ") || strings.Contains(x, "rsa-1_5") {
		t.Fatalf("EncryptionMethods %v", algs)
	}
	// Schema order: every KeyDescriptor before the services.
	if strings.LastIndex(x, "<md:KeyDescriptor") > strings.Index(x, "<md:SingleLogoutService") {
		t.Fatal("KeyDescriptor after a service")
	}
	// Without an encryption certificate the document is IdPMetadata's.
	if got := IdPMetadataWithEncryption("idp", "https://idp.test/sso", "", nil, cur.der); got != IdPMetadata("idp", "https://idp.test/sso", "", cur.der) {
		t.Fatal("metadata differs without an encryption key")
	}
}
