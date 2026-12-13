package saml

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"hash"
	"math/big"
	"strings"
	"testing"
)

// parsedEncrypted is saml:EncryptedAssertion as an SP would read it.
type parsedEncrypted struct {
	XMLName xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:assertion EncryptedAssertion"`
	Data    struct {
		Type   string `xml:"Type,attr"`
		Method struct {
			Algorithm string `xml:"Algorithm,attr"`
		} `xml:"http://www.w3.org/2001/04/xmlenc# EncryptionMethod"`
		KeyInfo struct {
			Key struct {
				Method struct {
					Algorithm string `xml:"Algorithm,attr"`
					Digest    struct {
						Algorithm string `xml:"Algorithm,attr"`
					} `xml:"http://www.w3.org/2000/09/xmldsig# DigestMethod"`
					MGF *struct {
						Algorithm string `xml:"Algorithm,attr"`
					} `xml:"http://www.w3.org/2009/xmlenc11# MGF"`
				} `xml:"http://www.w3.org/2001/04/xmlenc# EncryptionMethod"`
				Cert        string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
				CipherValue string `xml:"http://www.w3.org/2001/04/xmlenc# CipherData>CipherValue"`
			} `xml:"http://www.w3.org/2001/04/xmlenc# EncryptedKey"`
		} `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo"`
		CipherValue string `xml:"http://www.w3.org/2001/04/xmlenc# CipherData>CipherValue"`
	} `xml:"http://www.w3.org/2001/04/xmlenc# EncryptedData"`
}

// stdlibDecrypt is an independent XML Encryption decrypter written against
// the specifications with the standard library only (it shares no code with
// DecryptAssertion): RSA-OAEP key transport, then AES-GCM (IV || ciphertext
// || tag) or AES-CBC (IV || ciphertext, last plaintext byte = pad length).
func stdlibDecrypt(t testing.TB, e *parsedEncrypted, priv *rsa.PrivateKey) []byte {
	t.Helper()
	var oaep hash.Hash
	switch e.Data.KeyInfo.Key.Method.Algorithm {
	case "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p":
		oaep = sha1.New()
	case "http://www.w3.org/2009/xmlenc11#rsa-oaep":
		oaep = sha256.New()
	default:
		t.Fatalf("unexpected key transport %q", e.Data.KeyInfo.Key.Method.Algorithm)
	}
	wrapped, err := base64.StdEncoding.DecodeString(e.Data.KeyInfo.Key.CipherValue)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.DecryptOAEP(oaep, nil, priv, wrapped, nil)
	if err != nil {
		t.Fatalf("key transport: %v", err)
	}
	ct, err := base64.StdEncoding.DecodeString(e.Data.CipherValue)
	if err != nil {
		t.Fatal(err)
	}
	wantKeyLen := map[string]int{
		"http://www.w3.org/2001/04/xmlenc#aes128-cbc": 16, "http://www.w3.org/2001/04/xmlenc#aes256-cbc": 32,
		"http://www.w3.org/2009/xmlenc11#aes128-gcm": 16, "http://www.w3.org/2009/xmlenc11#aes256-gcm": 32,
	}[e.Data.Method.Algorithm]
	if len(key) != wantKeyLen {
		t.Fatalf("%s: session key is %d bytes, want %d", e.Data.Method.Algorithm, len(key), wantKeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(e.Data.Method.Algorithm, "-gcm") {
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		if len(ct) < 12+16 {
			t.Fatal("GCM ciphertext too short")
		}
		pt, err := gcm.Open(nil, ct[:12], ct[12:], nil)
		if err != nil {
			t.Fatalf("GCM authentication failed: %v", err)
		}
		return pt
	}
	if len(ct) < 32 || len(ct)%16 != 0 {
		t.Fatalf("CBC ciphertext length %d", len(ct))
	}
	pt := make([]byte, len(ct)-16)
	cipher.NewCBCDecrypter(block, ct[:16]).CryptBlocks(pt, ct[16:])
	pad := int(pt[len(pt)-1])
	if pad < 1 || pad > 16 {
		t.Fatalf("CBC padding byte %d", pad)
	}
	// We emit PKCS#7-style padding, which strict decrypters require.
	if !bytes.Equal(pt[len(pt)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		t.Fatalf("CBC padding is not PKCS#7: % x", pt[len(pt)-pad:])
	}
	return pt[:len(pt)-pad]
}

func TestEncryptedResponseAllAlgorithms(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	for _, method := range EncryptionMethods {
		for _, transport := range KeyTransports {
			name := method[0][strings.Index(method[0], "#")+1:] + "/" + transport[0][strings.Index(transport[0], "#")+1:]
			t.Run(name, func(t *testing.T) {
				p := baseParams()
				p.Encrypt = &Encryption{Cert: sp.cert, Method: method[0], KeyTransport: transport[0]}
				x, err := BuildResponse(p, idp.key, idp.der)
				if err != nil {
					t.Fatal(err)
				}
				// Nothing about the subject leaks in clear text.
				for _, secret := range []string{"alice@example.test", "<saml:Assertion", "admins", "_sess1", "saml:Subject"} {
					if strings.Contains(x, secret) {
						t.Fatalf("%q visible in an encrypted response", secret)
					}
				}
				r := parseResponse(t, x)
				if r.Assertion != nil || r.Encrypted == nil {
					t.Fatal("expected only an EncryptedAssertion")
				}
				// The Response signature covers the ciphertext.
				// Spec: saml / Signed Response around an encrypted assertion
				if err := checkBuiltSignature(x, &idp.key.PublicKey); err != nil {
					t.Fatalf("response signature: %v", err)
				}
				if err := VerifyXMLSignature([]byte(x), idp.cert); err != nil {
					t.Fatal(err)
				}

				var e parsedEncrypted
				if err := xml.Unmarshal([]byte(between(x, "<saml:EncryptedAssertion", "</saml:EncryptedAssertion>")), &e); err != nil {
					t.Fatal(err)
				}
				if e.Data.Type != "http://www.w3.org/2001/04/xmlenc#Element" || e.Data.Method.Algorithm != method[0] || e.Data.KeyInfo.Key.Method.Algorithm != transport[0] {
					t.Fatalf("declared algorithms: %+v", e.Data)
				}
				switch transport[0] {
				case KeyRSAOAEPMGF1P:
					if e.Data.KeyInfo.Key.Method.Digest.Algorithm != "http://www.w3.org/2000/09/xmldsig#sha1" || e.Data.KeyInfo.Key.Method.MGF != nil {
						t.Fatalf("rsa-oaep-mgf1p parameters: %+v", e.Data.KeyInfo.Key.Method)
					}
				case KeyRSAOAEP11:
					if e.Data.KeyInfo.Key.Method.Digest.Algorithm != "http://www.w3.org/2001/04/xmlenc#sha256" ||
						e.Data.KeyInfo.Key.Method.MGF == nil || e.Data.KeyInfo.Key.Method.MGF.Algorithm != "http://www.w3.org/2009/xmlenc11#mgf1sha256" {
						t.Fatalf("xmlenc11 rsa-oaep parameters: %+v", e.Data.KeyInfo.Key.Method)
					}
				}
				if e.Data.KeyInfo.Key.Cert != b64(sp.der) {
					t.Fatal("recipient certificate not named in EncryptedKey")
				}

				plain := string(stdlibDecrypt(t, &e, sp.key))
				if !strings.HasPrefix(plain, `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="`) || !strings.HasSuffix(plain, "</saml:Assertion>") {
					t.Fatalf("plaintext is not a standalone assertion: %.100s", plain)
				}
				// The plaintext is the signed assertion: its signature verifies
				// independently and through the package.
				if err := checkBuiltSignature(plain, &idp.key.PublicKey); err != nil {
					t.Fatalf("decrypted assertion signature: %v", err)
				}
				if err := VerifyXMLSignature([]byte(plain), idp.cert); err != nil {
					t.Fatal(err)
				}
				var a parsedAssertion
				if err := xml.Unmarshal([]byte(plain), &a); err != nil {
					t.Fatal(err)
				}
				if a.Subject.NameID.Value != "alice@example.test" || a.Conditions.Audiences[0] != "https://sp.test/metadata" || a.AuthnStatement.SessionIndex != "_sess1" {
					t.Fatalf("decrypted assertion content: %+v", a)
				}

				// DecryptAssertion agrees with the independent decrypter.
				encKey, _ := base64.StdEncoding.DecodeString(e.Data.KeyInfo.Key.CipherValue)
				cv, _ := base64.StdEncoding.DecodeString(e.Data.CipherValue)
				got, err := DecryptAssertion(method[0], transport[0], encKey, cv, sp.key)
				if err != nil || string(got) != plain {
					t.Fatalf("DecryptAssertion: %v", err)
				}
				// The wrong private key cannot unwrap the session key.
				if _, err := DecryptAssertion(method[0], transport[0], encKey, cv, idp.key); err == nil {
					t.Fatal("decrypted with the wrong private key")
				}
				// Neither can the other OAEP hash.
				other := KeyRSAOAEP11
				if transport[0] == KeyRSAOAEP11 {
					other = KeyRSAOAEPMGF1P
				}
				if _, err := DecryptAssertion(method[0], other, encKey, cv, sp.key); err == nil {
					t.Fatal("decrypted with the wrong OAEP digest")
				}
				// GCM authenticates the ciphertext.
				if strings.HasSuffix(method[0], "-gcm") {
					bad := append([]byte(nil), cv...)
					bad[len(bad)/2] ^= 1
					if _, err := DecryptAssertion(method[0], transport[0], encKey, bad, sp.key); err == nil {
						t.Fatal("modified GCM ciphertext accepted")
					}
				}
			})
		}
	}
}

func TestEncryptAssertionDefaultsAndFreshness(t *testing.T) {
	sp := rsaID(t, 1)
	assertion := El("saml:Assertion", "ID", "_a1").Add(El("saml:Issuer").T("idp"))
	parse := func(n *Node) *parsedEncrypted {
		t.Helper()
		var e parsedEncrypted
		if err := xml.Unmarshal([]byte(n.Canonical()), &e); err != nil {
			t.Fatal(err)
		}
		return &e
	}
	n, err := EncryptAssertion(assertion, Encryption{Cert: sp.cert})
	if err != nil {
		t.Fatal(err)
	}
	e := parse(n)
	// Spec: saml / Defaults and freshness
	// Defaults: AES-256-GCM with rsa-oaep-mgf1p.
	if e.Data.Method.Algorithm != "http://www.w3.org/2009/xmlenc11#aes256-gcm" || e.Data.KeyInfo.Key.Method.Algorithm != "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" {
		t.Fatalf("defaults: %+v", e.Data)
	}
	// Spec: saml / Decryptable by an independent implementation
	if got := string(stdlibDecrypt(t, e, sp.key)); got != assertion.Canonical() {
		t.Fatalf("plaintext %q", got)
	}
	// The input node is not modified.
	if assertion.Canonical() != `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"><saml:Issuer>idp</saml:Issuer></saml:Assertion>` {
		t.Fatal("EncryptAssertion modified its input")
	}
	// A fresh session key and IV every time.
	n2, err := EncryptAssertion(assertion, Encryption{Cert: sp.cert})
	if err != nil {
		t.Fatal(err)
	}
	e2 := parse(n2)
	if e.Data.CipherValue == e2.Data.CipherValue || e.Data.KeyInfo.Key.CipherValue == e2.Data.KeyInfo.Key.CipherValue {
		t.Fatal("ciphertext repeated")
	}
	// CBC: plaintexts of every length modulo the block size pad correctly.
	for extra := range 17 {
		a := El("saml:Assertion", "ID", "_a1").Add(El("saml:Issuer").T(strings.Repeat("x", extra)))
		n, err := EncryptAssertion(a, Encryption{Cert: sp.cert, Method: EncAES128CBC})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(stdlibDecrypt(t, parse(n), sp.key)); got != a.Canonical() {
			t.Fatalf("CBC round trip with %d extra bytes: %q", extra, got)
		}
	}
}

// Spec: saml / Unsupported key or algorithm
func TestEncryptAssertionErrors(t *testing.T) {
	sp := rsaID(t, 1)
	assertion := El("saml:Assertion", "ID", "_a1").Add(El("saml:Issuer").T("idp"))
	_, ecCert := ecID(t, elliptic.P256())
	small, _ := new(big.Int).SetString(strings.Repeat("f", 127)+"1", 16)
	weak := &x509.Certificate{PublicKey: &rsa.PublicKey{N: small, E: 65537}}
	cases := []struct {
		name string
		enc  Encryption
		want string
	}{
		{"no_certificate", Encryption{}, "no encryption certificate"},
		{"ec_certificate", Encryption{Cert: ecCert}, "must contain an RSA key"},
		{"unknown_method", Encryption{Cert: sp.cert, Method: "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"}, "unsupported encryption method"},
		{"unknown_transport", Encryption{Cert: sp.cert, KeyTransport: "http://www.w3.org/2001/04/xmlenc#rsa-1_5"}, "unsupported key transport"},
		{"unusable_rsa_key", Encryption{Cert: weak}, "rsa"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, err := EncryptAssertion(assertion, c.enc)
			wantErr(t, err, c.want)
			if n != nil {
				t.Fatal("a node was returned together with an error")
			}
			// BuildResponse passes the error on instead of sending the
			// assertion in clear text.
			idp := rsaID(t, 0)
			p := baseParams()
			p.Encrypt = &c.enc
			out, err := BuildResponse(p, idp.key, idp.der)
			wantErr(t, err, c.want)
			if out != "" {
				t.Fatalf("BuildResponse returned output with an encryption error: %.80s", out)
			}
		})
	}
	// encryptData itself rejects impossible keys and unknown methods.
	if _, err := encryptData(EncAES256GCM, make([]byte, 7), []byte("x")); err == nil {
		t.Fatal("7-byte AES key accepted")
	}
	_, err := encryptData("bogus", make([]byte, 16), []byte("x"))
	wantErr(t, err, "unsupported encryption method")
}

// With an encrypted assertion the bad_signature fault must still reach the
// SP: the assertion inside the ciphertext is the tampered one.
func TestEncryptedResponseBadSignatureFault(t *testing.T) {
	idp, sp := rsaID(t, 0), rsaID(t, 1)
	p := baseParams()
	p.Fault = FaultBadSignature
	p.Encrypt = &Encryption{Cert: sp.cert}
	x, err := BuildResponse(p, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	var e parsedEncrypted
	if err := xml.Unmarshal([]byte(between(x, "<saml:EncryptedAssertion", "</saml:EncryptedAssertion>")), &e); err != nil {
		t.Fatal(err)
	}
	plain := string(stdlibDecrypt(t, &e, sp.key))
	if !strings.Contains(plain, "alice@example.test.tampered</saml:NameID>") {
		t.Fatal("decrypted assertion was not tampered with")
	}
	if err := checkBuiltSignature(plain, &idp.key.PublicKey); err == nil {
		t.Fatal("decrypted assertion signature is valid despite the fault")
	}
	wantErr(t, VerifyXMLSignature([]byte(plain), idp.cert), "digest mismatch")

	// The unsigned fault combined with encryption: no signature inside or out.
	p.Fault = FaultUnsigned
	x, err = BuildResponse(p, idp.key, idp.der)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(x, "<ds:Signature") {
		t.Fatal("unsigned fault left a Response signature")
	}
	e = parsedEncrypted{}
	if err := xml.Unmarshal([]byte(between(x, "<saml:EncryptedAssertion", "</saml:EncryptedAssertion>")), &e); err != nil {
		t.Fatal(err)
	}
	if plain := string(stdlibDecrypt(t, &e, sp.key)); strings.Contains(plain, "Signature") || !strings.Contains(plain, ">alice@example.test<") {
		t.Fatalf("unsigned+encrypted assertion: %.200s", plain)
	}
}

func TestDecryptAssertionErrors(t *testing.T) {
	sp := rsaID(t, 1)
	wrap := func(h hash.Hash, key []byte) []byte {
		t.Helper()
		out, err := rsa.EncryptOAEP(h, rand.Reader, &sp.key.PublicKey, key, nil)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	key := bytes.Repeat([]byte{7}, 16)
	encKey := wrap(sha1.New(), key)
	block, _ := aes.NewCipher(key)
	cbc := func(plainBlocks []byte) []byte {
		iv := bytes.Repeat([]byte{9}, 16)
		out := make([]byte, len(plainBlocks))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plainBlocks)
		return append(iv, out...)
	}
	padded := func(last byte) []byte {
		b := bytes.Repeat([]byte("A"), 16)
		b[15] = last
		return cbc(b)
	}

	// Ciphertexts made here with the standard library decrypt correctly.
	got, err := DecryptAssertion(EncAES128CBC, KeyRSAOAEPMGF1P, encKey, padded(5), sp.key)
	if err != nil || string(got) != "AAAAAAAAAAA" {
		t.Fatalf("stdlib CBC ciphertext: %q %v", got, err)
	}
	// XML Encryption only defines the last padding byte; the others are
	// arbitrary, and a whole block of padding is allowed.
	got, err = DecryptAssertion(EncAES128CBC, KeyRSAOAEPMGF1P, encKey, padded(16), sp.key)
	if err != nil || len(got) != 0 {
		t.Fatalf("full padding block: %q %v", got, err)
	}
	gcm, _ := cipher.NewGCM(block)
	nonce := bytes.Repeat([]byte{3}, 12)
	sealed := gcm.Seal(append([]byte(nil), nonce...), nonce, []byte("hello"), nil)
	got, err = DecryptAssertion(EncAES128GCM, KeyRSAOAEPMGF1P, encKey, sealed, sp.key)
	if err != nil || string(got) != "hello" {
		t.Fatalf("stdlib GCM ciphertext: %q %v", got, err)
	}
	got, err = DecryptAssertion(EncAES128GCM, KeyRSAOAEP11, wrap(sha256.New(), key), sealed, sp.key)
	if err != nil || string(got) != "hello" {
		t.Fatalf("SHA-256 OAEP: %q %v", got, err)
	}

	cases := []struct {
		name   string
		method string
		encKey []byte
		cv     []byte
		want   string
	}{
		{"garbage_encrypted_key", EncAES128GCM, []byte("not an RSA ciphertext"), sealed, "decryption error"},
		{"session_key_wrong_size", EncAES128GCM, wrap(sha1.New(), []byte("short")), sealed, "invalid key size"},
		{"gcm_too_short", EncAES128GCM, encKey, sealed[:27], "ciphertext too short"},
		{"gcm_empty", EncAES128GCM, encKey, nil, "ciphertext too short"},
		{"gcm_truncated_tag", EncAES128GCM, encKey, sealed[:len(sealed)-1], "authentication failed"},
		{"cbc_only_iv", EncAES128CBC, encKey, make([]byte, 16), "bad CBC ciphertext length"},
		{"cbc_not_block_multiple", EncAES128CBC, encKey, make([]byte, 33), "bad CBC ciphertext length"},
		{"cbc_empty", EncAES256CBC, encKey, nil, "bad CBC ciphertext length"},
		{"cbc_padding_zero", EncAES128CBC, encKey, padded(0), "bad padding"},
		{"cbc_padding_too_long", EncAES128CBC, encKey, padded(17), "bad padding"},
		{"unknown_method", "http://www.w3.org/2001/04/xmlenc#tripledes-cbc", encKey, sealed, "unsupported encryption method"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := DecryptAssertion(c.method, KeyRSAOAEPMGF1P, c.encKey, c.cv, sp.key)
			wantErr(t, err, c.want)
			if out != nil {
				t.Fatalf("plaintext returned together with an error: %q", out)
			}
		})
	}
	if _, err := DecryptAssertion(EncAES128GCM, KeyRSAOAEPMGF1P, encKey, sealed, rsaID(t, 0).key); !errors.Is(err, rsa.ErrDecryption) {
		t.Fatalf("wrong private key: %v", err)
	}
}

func TestAlgorithmTables(t *testing.T) {
	wantMethods := []string{
		"http://www.w3.org/2009/xmlenc11#aes256-gcm", "http://www.w3.org/2009/xmlenc11#aes128-gcm",
		"http://www.w3.org/2001/04/xmlenc#aes256-cbc", "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
	}
	if len(EncryptionMethods) != len(wantMethods) {
		t.Fatalf("EncryptionMethods: %v", EncryptionMethods)
	}
	for i, m := range EncryptionMethods {
		if m[0] != wantMethods[i] || m[1] == "" {
			t.Errorf("EncryptionMethods[%d] = %v", i, m)
		}
	}
	wantTransports := []string{"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep"}
	if len(KeyTransports) != len(wantTransports) {
		t.Fatalf("KeyTransports: %v", KeyTransports)
	}
	for i, k := range KeyTransports {
		if k[0] != wantTransports[i] || k[1] == "" {
			t.Errorf("KeyTransports[%d] = %v", i, k)
		}
	}
}
