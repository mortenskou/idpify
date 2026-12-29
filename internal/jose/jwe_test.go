package jose

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"
)

// TestJWEAppendixB checks A128CBC-HS256 against RFC 7516 Appendix B.
func TestJWEAppendixB(t *testing.T) {
	t.Parallel()
	key := []byte{4, 211, 31, 197, 84, 157, 252, 254, 11, 100, 157, 250, 63, 170, 106, 206, 107, 124, 212, 45, 111, 107, 9, 219, 200, 177, 0, 240, 143, 156, 44, 207}
	plain := []byte("Live long and prosper.")
	aad := []byte("eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0")
	iv := []byte{3, 22, 60, 12, 43, 67, 104, 105, 108, 108, 105, 99, 111, 116, 104, 101}
	wantCT := []byte{40, 57, 83, 181, 119, 33, 133, 148, 198, 185, 243, 24, 152, 230, 6, 75, 129, 223, 127, 19, 210, 82, 183, 230, 168, 33, 215, 104, 143, 112, 56, 102}
	wantTag := []byte{83, 73, 191, 98, 104, 205, 211, 128, 201, 189, 199, 133, 32, 38, 194, 85}
	ct, tag, err := sealContent(EncA128CBCHS256, key, iv, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ct, wantCT) || !bytes.Equal(tag, wantTag) {
		t.Fatalf("ciphertext %v tag %v", ct, tag)
	}
	got, err := openContent(EncA128CBCHS256, key, iv, ct, aad, tag)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %q %v", got, err)
	}
}

var testEncKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

// TestJWERoundTrip encrypts with every key management and content
// encryption algorithm, checks the header, and decrypts.
func TestJWERoundTrip(t *testing.T) {
	t.Parallel()
	plain := []byte("eyJhbGciOiJSUzI1NiJ9.e30.sig")
	for _, alg := range JWEAlgs {
		for _, enc := range JWEEncs {
			tok, err := EncryptJWE(plain, &testEncKey.PublicKey, "e1", alg, enc, "JWT")
			if err != nil {
				t.Fatalf("%s %s: %v", alg, enc, err)
			}
			parts := strings.Split(tok, ".")
			if len(parts) != 5 {
				t.Fatalf("%s %s: %d parts", alg, enc, len(parts))
			}
			hb, _ := b64.DecodeString(parts[0])
			var h map[string]string
			json.Unmarshal(hb, &h)
			if h["alg"] != alg || h["enc"] != enc || h["cty"] != "JWT" || h["kid"] != "e1" {
				t.Fatalf("header %v", h)
			}
			got, err := DecryptJWE(tok, testEncKey)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%s %s: decrypt %q %v", alg, enc, got, err)
			}
			// A changed byte of the ciphertext or the tag fails.
			for _, i := range []int{3, 4} {
				p := append([]string(nil), parts...)
				b, _ := b64.DecodeString(p[i])
				b[0] ^= 1
				p[i] = b64.EncodeToString(b)
				if _, err := DecryptJWE(strings.Join(p, "."), testEncKey); err == nil {
					t.Fatalf("%s %s: part %d tampered decrypts", alg, enc, i)
				}
			}
			// Another key fails.
			other, _ := rsa.GenerateKey(rand.Reader, 2048)
			if _, err := DecryptJWE(tok, other); err == nil {
				t.Fatalf("%s %s: other key decrypts", alg, enc)
			}
		}
	}
}

func TestJWERefusesUnknown(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{{"RSA1_5", EncA128GCM}, {"ECDH-ES", EncA128GCM}, {JWERSAOAEP, "A192GCM"}} {
		if _, err := EncryptJWE([]byte("x"), &testEncKey.PublicKey, "", c[0], c[1], ""); err == nil {
			t.Fatalf("%v accepted", c)
		}
	}
}
