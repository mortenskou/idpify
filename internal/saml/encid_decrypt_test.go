package saml

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
)

// encOpts describes an EncryptedID written by hand for the decryptor tests,
// with the standard library only and without encryptElement.
type encOpts struct {
	method, transport string
	digest, mgf       string // URIs; "" leaves the element out
	sibling           bool   // EncryptedKey next to EncryptedData instead of inside its KeyInfo
	to                *rsa.PublicKey
	oaepHash, mgfHash crypto.Hash // what the key is really wrapped with
	alterCipher       bool
	rsa15             bool // wrap with PKCS#1 v1.5 (for the rsa-1_5 case)
}

func handEncryptedID(t *testing.T, plaintext string, o encOpts) string {
	t.Helper()
	keyLen := 32
	if strings.Contains(o.method, "128") {
		keyLen = 16
	}
	key := make([]byte, keyLen)
	rand.Read(key)
	block, _ := aes.NewCipher(key)
	var ct []byte
	if strings.HasSuffix(o.method, "-gcm") {
		g, _ := cipher.NewGCM(block)
		iv := make([]byte, 12)
		rand.Read(iv)
		ct = g.Seal(iv, iv, []byte(plaintext), nil)
	} else {
		// XML Encryption padding: random bytes, then the pad length.
		pad := 16 - len(plaintext)%16
		buf := append([]byte(plaintext), make([]byte, pad)...)
		rand.Read(buf[len(plaintext) : len(buf)-1])
		buf[len(buf)-1] = byte(pad)
		iv := make([]byte, 16)
		rand.Read(iv)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
		ct = append(iv, buf...)
	}
	if o.alterCipher {
		ct[len(ct)-3] ^= 0x40
	}
	var ek []byte
	var err error
	if o.rsa15 {
		ek, err = rsa.EncryptPKCS1v15(rand.Reader, o.to, key)
	} else {
		ek, err = rsa.EncryptOAEPWithOptions(rand.Reader, o.to, key, &rsa.OAEPOptions{Hash: o.oaepHash, MGFHash: o.mgfHash})
	}
	if err != nil {
		t.Fatal(err)
	}
	km := `<xenc:EncryptionMethod Algorithm="` + o.transport + `">`
	if o.digest != "" {
		km += `<ds:DigestMethod xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="` + o.digest + `"/>`
	}
	if o.mgf != "" {
		km += `<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="` + o.mgf + `"/>`
	}
	km += `</xenc:EncryptionMethod>`
	encKey := `<xenc:EncryptedKey xmlns:xenc="http://www.w3.org/2001/04/xmlenc#">` + km +
		`<xenc:CipherData><xenc:CipherValue>` + b64(ek) + "\n</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>"
	keyInfo := ""
	if !o.sibling {
		keyInfo = `<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + encKey + `</ds:KeyInfo>`
	}
	data := `<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">` +
		`<xenc:EncryptionMethod Algorithm="` + o.method + `"/>` + keyInfo +
		`<xenc:CipherData><xenc:CipherValue>` + b64(ct) + `</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>`
	if o.sibling {
		data += encKey
	}
	return `<saml:EncryptedID>` + data + `</saml:EncryptedID>`
}

func logoutWith(subject string) []byte {
	return []byte(logoutOpen + `ID="_lr9" Version="2.0"><saml:Issuer>https://sp.test/metadata</saml:Issuer>` + subject +
		`<samlp:SessionIndex>_s1</samlp:SessionIndex></samlp:LogoutRequest>`)
}

const plainNameID = `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="` + NameIDEmail + `"> alice@example.test </saml:NameID>`

func TestDecryptEncryptedIDAccepted(t *testing.T) {
	idp, other := rsaID(t, 0), rsaID(t, 1)
	const sha256URI, mgf1sha1, mgf1sha256 = DigestSHA256, "http://www.w3.org/2009/xmlenc11#mgf1sha1", MGF1SHA256
	transports := []struct {
		name                string
		transport, dig, mgf string
		oaepHash, mgfHash   crypto.Hash
	}{
		{"mgf1p", KeyRSAOAEPMGF1P, DigestSHA1, "", crypto.SHA1, crypto.SHA1},
		{"mgf1p-no-digest", KeyRSAOAEPMGF1P, "", "", crypto.SHA1, crypto.SHA1},
		{"oaep11-sha256-default-mgf", KeyRSAOAEP11, sha256URI, "", crypto.SHA256, crypto.SHA1},
		{"oaep11-sha256-mgf1sha1", KeyRSAOAEP11, sha256URI, mgf1sha1, crypto.SHA256, crypto.SHA1},
		{"oaep11-sha256-mgf1sha256", KeyRSAOAEP11, sha256URI, mgf1sha256, crypto.SHA256, crypto.SHA256},
		{"oaep11-sha1", KeyRSAOAEP11, DigestSHA1, "", crypto.SHA1, crypto.SHA1},
	}
	for _, method := range []string{EncAES128GCM, EncAES256GCM, EncAES128CBC, EncAES256CBC} {
		for _, tr := range transports {
			for _, sibling := range []bool{false, true} {
				name := method[strings.Index(method, "#")+1:] + "/" + tr.name
				if sibling {
					name += "/sibling"
				}
				t.Run(name, func(t *testing.T) {
					x := handEncryptedID(t, plainNameID, encOpts{method: method, transport: tr.transport, digest: tr.dig, mgf: tr.mgf,
						sibling: sibling, to: &idp.key.PublicKey, oaepHash: tr.oaepHash, mgfHash: tr.mgfHash})
					r, err := ParseLogoutRequest(logoutWith(x))
					if err != nil {
						t.Fatal(err)
					}
					if !r.HasEncryptedID() || r.NameID.Value != "" {
						t.Fatalf("before decryption: %+v", r.NameID)
					}
					// The IdP's previous key first, as after a rotation.
					if err := r.DecryptNameID(other.key, idp.key); err != nil {
						t.Fatal(err)
					}
					if r.NameID.Value != "alice@example.test" || r.NameID.Format != NameIDEmail {
						t.Fatalf("NameID %+v", r.NameID)
					}
				})
			}
		}
	}
	// The IdP's own encryptElement output decrypts too.
	n, err := encryptElement(El("saml:NameID", "Format", NameIDPersistent).T("u-1"), "saml:EncryptedID", Encryption{Cert: idp.cert, KeyTransport: KeyRSAOAEP11})
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseLogoutRequest(logoutWith(n.Canonical()))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.DecryptNameID(idp.key); err != nil || r.NameID.Value != "u-1" || r.NameID.Format != NameIDPersistent {
		t.Fatalf("own output: %+v %v", r.NameID, err)
	}
	// A plain NameID needs no decryption.
	r, err = ParseLogoutRequest(logoutWith(`<saml:NameID>bob</saml:NameID>`))
	if err != nil || r.HasEncryptedID() || r.DecryptNameID(idp.key) != nil || r.NameID.Value != "bob" {
		t.Fatalf("plain NameID: %+v %v", r, err)
	}
}

func TestDecryptEncryptedIDRefused(t *testing.T) {
	idp, other := rsaID(t, 0), rsaID(t, 1)
	good := encOpts{method: EncAES256GCM, transport: KeyRSAOAEPMGF1P, to: &idp.key.PublicKey, oaepHash: crypto.SHA1, mgfHash: crypto.SHA1}
	with := func(f func(*encOpts)) encOpts { o := good; f(&o); return o }
	decrypt := func(t *testing.T, subject string) error {
		t.Helper()
		r, err := ParseLogoutRequest(logoutWith(subject))
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		err = r.DecryptNameID(idp.key)
		if err == nil {
			t.Fatalf("decrypted to %+v", r.NameID)
		}
		if r.NameID.Value != "" {
			t.Fatal("a NameID was set although decryption failed")
		}
		return err
	}
	const generic = "could not decrypt the NameID"
	for _, c := range []struct {
		name, subject, want string
	}{
		{"rsa-1_5", handEncryptedID(t, plainNameID, with(func(o *encOpts) {
			o.transport, o.rsa15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5", true
		})), "rsa-1_5"},
		{"unsupported content", strings.Replace(handEncryptedID(t, plainNameID, good), EncAES256GCM, "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", 1), "tripledes-cbc"},
		{"unsupported digest", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.digest = "http://www.w3.org/2001/04/xmlenc#sha512" })), "sha512"},
		{"unsupported MGF", handEncryptedID(t, plainNameID, with(func(o *encOpts) {
			o.transport, o.digest, o.mgf = KeyRSAOAEP11, DigestSHA256, "http://www.w3.org/2009/xmlenc11#mgf1sha512"
		})), "mgf1sha512"},
		{"wrong key", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.to = &other.key.PublicKey })), generic},
		{"wrong OAEP digest", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.oaepHash, o.mgfHash = crypto.SHA256, crypto.SHA256 })), generic},
		{"altered GCM", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.alterCipher = true })), generic},
		{"altered CBC", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.method, o.alterCipher = EncAES128CBC, true })), generic},
		{"wrong key length", handEncryptedID(t, plainNameID, with(func(o *encOpts) { o.method = EncAES128GCM })) /* relabelled below */, ""},
		{"not a NameID", handEncryptedID(t, `<saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Name="x"/>`, good), "not a saml:NameID"},
		{"two NameIDs", handEncryptedID(t, plainNameID+plainNameID, good), "multiple root"},
		{"NameID with a child", handEncryptedID(t, `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><saml:X>a</saml:X></saml:NameID>`, good), "not a saml:NameID"},
		{"NameID in another namespace", handEncryptedID(t, `<saml:NameID xmlns:saml="urn:other">a</saml:NameID>`, good), "not a saml:NameID"},
		{"DTD", handEncryptedID(t, `<!DOCTYPE x [<!ENTITY e "alice">]>`+plainNameID, good), "DTD"},
		{"empty NameID", handEncryptedID(t, `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"> </saml:NameID>`, good), "empty"},
		{"two keys", strings.Replace(handEncryptedID(t, plainNameID, good), "</saml:EncryptedID>",
			between(handEncryptedID(t, plainNameID, good), "<xenc:EncryptedKey", "</xenc:EncryptedKey>")+"</saml:EncryptedID>", 1), "exactly one EncryptedKey"},
		{"no key", `<saml:EncryptedID><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptionMethod Algorithm="` + EncAES256GCM +
			`"/><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedID>`, "exactly one EncryptedKey"},
		{"two EncryptedData", strings.Replace(handEncryptedID(t, plainNameID, good), "</saml:EncryptedID>",
			between(handEncryptedID(t, plainNameID, good), "<xenc:EncryptedData", "</xenc:EncryptedData>")+"</saml:EncryptedID>", 1), "EncryptedData"},
		{"content type", strings.Replace(handEncryptedID(t, plainNameID, good), "xmlenc#Element", "xmlenc#Content", 1), "Type"},
		{"cipher reference", strings.Replace(handEncryptedID(t, plainNameID, good), "<xenc:CipherData><xenc:CipherValue>",
			`<xenc:CipherData><xenc:CipherReference URI="http://x.test/c"/><xenc:CipherValue>`, 1), "CipherValue"},
		{"not base64", strings.Replace(handEncryptedID(t, plainNameID, good), "<xenc:CipherValue>", "<xenc:CipherValue>!!", 1), "base64"},
	} {
		t.Run(c.name, func(t *testing.T) {
			subject := c.subject
			want := c.want
			if c.name == "wrong key length" {
				// A 16-byte key declared as AES-256: a key of the wrong size
				// for the declared algorithm is a decryption failure.
				subject, want = strings.Replace(subject, `Algorithm="`+EncAES128GCM+`"`, `Algorithm="`+EncAES256GCM+`"`, 1), generic
			}
			err := decrypt(t, subject)
			// From unwrapping the key onwards every failure has the one
			// generic message; the reason is only in the wrapped error.
			var de *DecryptError
			afterKey := strings.Contains("wrong key|wrong OAEP digest|altered GCM|altered CBC|wrong key length|not a NameID|two NameIDs|"+
				"NameID with a child|NameID in another namespace|DTD|empty NameID", c.name)
			if afterKey != errors.As(err, &de) {
				t.Fatalf("%v: DecryptError %v, want %v", err, !afterKey, afterKey)
			}
			detail := err.Error()
			if afterKey {
				if detail != "saml: "+generic {
					t.Fatalf("message %q is not the generic one", detail)
				}
				detail += ": " + errors.Unwrap(err).Error()
			}
			wantErr(t, errors.New(detail), want)
		})
	}
	// rsa-1_5 names the accepted algorithms too.
	err := decrypt(t, handEncryptedID(t, plainNameID, with(func(o *encOpts) {
		o.transport, o.rsa15 = "http://www.w3.org/2001/04/xmlenc#rsa-1_5", true
	})))
	for _, a := range []string{KeyRSAOAEPMGF1P, KeyRSAOAEP11} {
		wantErr(t, err, a)
	}
	// Every decryption failure has the same message.
	for _, o := range []encOpts{with(func(o *encOpts) { o.to = &other.key.PublicKey }), with(func(o *encOpts) { o.alterCipher = true }),
		with(func(o *encOpts) { o.method, o.alterCipher = EncAES256CBC, true })} {
		if err := decrypt(t, handEncryptedID(t, plainNameID, o)); err.Error() != "saml: "+generic {
			t.Fatalf("decryption failure reported as %q", err)
		}
	}
}

func TestParseLogoutRequestSubjectForms(t *testing.T) {
	idp := rsaID(t, 0)
	enc := handEncryptedID(t, plainNameID, encOpts{method: EncAES256GCM, transport: KeyRSAOAEPMGF1P, to: &idp.key.PublicKey, oaepHash: crypto.SHA1, mgfHash: crypto.SHA1})
	for name, c := range map[string]struct{ subject, want string }{
		"both":            {`<saml:NameID>a</saml:NameID>` + enc, "both a NameID and an EncryptedID"},
		"both, reversed":  {enc + `<saml:NameID>a</saml:NameID>`, "both a NameID and an EncryptedID"},
		"neither":         {``, "needs a NameID or an EncryptedID"},
		"two EncryptedID": {enc + enc, "more than one"},
		"two NameID":      {`<saml:NameID>a</saml:NameID><saml:NameID>b</saml:NameID>`, "more than one"},
	} {
		r, err := ParseLogoutRequest(logoutWith(c.subject))
		if err == nil || !strings.Contains(err.Error(), c.want) || r != nil {
			t.Errorf("%s: %+v %v, want an error mentioning %q", name, r, err, c.want)
		}
	}
}
