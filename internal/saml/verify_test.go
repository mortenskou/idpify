package saml

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfCert(t *testing.T) (*rsa.PrivateKey, []byte, *x509.Certificate) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "sp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	return k, der, c
}

// Our own signer's output must verify, and our canonicalizer must reproduce
// the canonical bytes the builder emits.
func TestVerifyRoundTrip(t *testing.T) {
	k, der, cert := selfCert(t)
	msg := BuildLogoutRequest("http://sp", "http://idp/slo", "alice", NameIDEmail, "_s1", time.Now())
	if err := Sign(msg, k, der); err != nil {
		t.Fatal(err)
	}
	x := msg.Canonical()
	if err := VerifyXMLSignature([]byte(x), cert); err != nil {
		t.Fatal(err)
	}
	tree, _ := parseTree([]byte(x))
	m, _ := modeFor(ExcC14N, "")
	if got := string(canonicalize(tree, nil, m)); got != x {
		t.Fatalf("canonical mismatch:\n%s\n%s", got, x)
	}
	// Tampering is detected.
	if err := VerifyXMLSignature([]byte(strings.Replace(x, ">alice<", ">mallory<", 1)), cert); err == nil {
		t.Fatal("tampered message accepted")
	}
	// Wrong key.
	_, _, other := selfCert(t)
	if err := VerifyXMLSignature([]byte(x), other); err == nil {
		t.Fatal("wrong key accepted")
	}
	// Unsigned.
	if err := VerifyXMLSignature([]byte(BuildLogoutRequest("a", "b", "c", "d", "e", time.Now()).Canonical()), cert); !errors.Is(err, ErrNotSigned) {
		t.Fatalf("want ErrNotSigned, got %v", err)
	}
}
