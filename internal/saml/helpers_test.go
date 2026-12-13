package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// RSA key generation is the slowest part of these tests, so the keys are
// generated once and shared.
type rsaIdentity struct {
	key  *rsa.PrivateKey
	der  []byte
	cert *x509.Certificate
}

var (
	rsaOnce sync.Once
	rsaIDs  [2]rsaIdentity
)

func certFor(t testing.TB, cn string, pub any, signer crypto.Signer) ([]byte, *x509.Certificate) {
	t.Helper()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, c
}

// rsaID returns one of two distinct shared RSA identities.
func rsaID(t testing.TB, i int) rsaIdentity {
	t.Helper()
	rsaOnce.Do(func() {
		for j := range rsaIDs {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			der, c := certFor(t, fmt.Sprintf("rsa-%d", j), &k.PublicKey, k)
			rsaIDs[j] = rsaIdentity{k, der, c}
		}
	})
	return rsaIDs[i]
}

// brokenRSAKey returns a key whose private exponent does not match its
// public key, which makes crypto/rsa refuse to sign with it.
func brokenRSAKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k := rsaID(t, 0).key
	return &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: new(big.Int).Set(k.N), E: k.E},
		D:         new(big.Int).Add(k.D, big.NewInt(2)),
		Primes:    []*big.Int{new(big.Int).Set(k.Primes[0]), new(big.Int).Set(k.Primes[1])},
	}
}

func ecID(t testing.TB, curve elliptic.Curve) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, c := certFor(t, "ec", &k.PublicKey, k)
	return k, c
}

func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Independent algorithm tables (deliberately not shared with verify.go).
var testDigests = map[string]func() hash.Hash{
	"http://www.w3.org/2000/09/xmldsig#sha1":          sha1.New,
	"http://www.w3.org/2001/04/xmlenc#sha256":         sha256.New,
	"http://www.w3.org/2001/04/xmldsig-more#sha384":   sha512.New384,
	"http://www.w3.org/2001/04/xmlenc#sha512":         sha512.New,
	"http://www.w3.org/2001/04/xmldsig-more#sha224":   nil, // not supported by the IdP
	"http://www.w3.org/2001/04/xmldsig-more#md5":      nil,
	"http://www.w3.org/2007/05/xmldsig-more#sha3-256": nil,
}

var testSigHashes = map[string]crypto.Hash{
	"http://www.w3.org/2000/09/xmldsig#rsa-sha1":          crypto.SHA1,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   crypto.SHA512,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": crypto.SHA256,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": crypto.SHA384,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": crypto.SHA512,
}

// rawSign signs data the way XML-DSig does for the given algorithm URI:
// PKCS#1 v1.5 for RSA, fixed-width r||s for ECDSA.
func rawSign(t testing.TB, alg string, signer crypto.Signer, data []byte) []byte {
	t.Helper()
	h, ok := testSigHashes[alg]
	if !ok {
		t.Fatalf("test bug: unknown signature algorithm %q", alg)
	}
	hh := h.New()
	hh.Write(data)
	digest := hh.Sum(nil)
	switch k := signer.(type) {
	case *rsa.PrivateKey:
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, h, digest)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			t.Fatal(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	}
	t.Fatalf("test bug: unsupported signer %T", signer)
	return nil
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func deflate(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(data)
	w.Close()
	return buf.Bytes()
}

func inflate(t testing.TB, data []byte) []byte {
	t.Helper()
	out, err := io.ReadAll(flate.NewReader(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// wantErr fails unless err is non-nil and mentions substr.
func wantErr(t testing.TB, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error containing %q, got nil", substr)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected an error containing %q, got %q", substr, err)
	}
}

// replaceOnce replaces exactly one occurrence and fails when old is absent
// or ambiguous, so a mutation test can never silently test the original.
func replaceOnce(t testing.TB, s, old, new string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("test bug: %q occurs %d times, want 1", old, n)
	}
	return strings.Replace(s, old, new, 1)
}

var (
	firstSigRe = regexp.MustCompile(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">.*?</ds:Signature>`)
	sigInfoRe  = regexp.MustCompile(`<ds:SignedInfo>.*</ds:SignedInfo>`)
	sigValueRe = regexp.MustCompile(`<ds:SignatureValue>([^<]+)</ds:SignatureValue>`)
	digValueRe = regexp.MustCompile(`<ds:DigestValue>([^<]+)</ds:DigestValue>`)
	refURIRe   = regexp.MustCompile(`<ds:Reference URI="([^"]*)">`)
	rootIDRe   = regexp.MustCompile(`^<[^>]* ID="([^"]+)"`)
)

// checkBuiltSignature verifies the enveloped signature our builder put on
// element (a standalone, already canonical element whose own Signature is the
// first one in document order) using only the standard library: SHA-256 over
// the element minus the signature, and RSA PKCS#1 v1.5 over SignedInfo.
func checkBuiltSignature(element string, pub *rsa.PublicKey) error {
	sig := firstSigRe.FindString(element)
	if sig == "" {
		return errors.New("no signature")
	}
	id := rootIDRe.FindStringSubmatch(element)
	ref := refURIRe.FindStringSubmatch(sig)
	if id == nil || ref == nil || ref[1] != "#"+id[1] {
		return fmt.Errorf("reference %v does not point at root ID %v", ref, id)
	}
	d := sha256.Sum256([]byte(strings.Replace(element, sig, "", 1)))
	dv := digValueRe.FindStringSubmatch(sig)
	if dv == nil || dv[1] != b64(d[:]) {
		return errors.New("digest mismatch")
	}
	si := strings.Replace(sigInfoRe.FindString(sig), "<ds:SignedInfo>", `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`, 1)
	sv := sigValueRe.FindStringSubmatch(sig)
	if sv == nil {
		return errors.New("no SignatureValue")
	}
	raw, err := base64.StdEncoding.DecodeString(sv[1])
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(si))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], raw); err != nil {
		return errors.New("SignedInfo signature invalid")
	}
	return nil
}

// between returns the first substring of s that starts with open and ends
// with close, or "".
func between(s, open, close string) string {
	i := strings.Index(s, open)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], close)
	if j < 0 {
		return ""
	}
	return s[i : i+j+len(close)]
}
