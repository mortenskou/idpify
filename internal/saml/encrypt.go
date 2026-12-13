package saml

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
)

// XML Encryption algorithm identifiers.
const (
	EncAES128CBC = "http://www.w3.org/2001/04/xmlenc#aes128-cbc"
	EncAES256CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	EncAES128GCM = "http://www.w3.org/2009/xmlenc11#aes128-gcm"
	EncAES256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"

	KeyRSAOAEPMGF1P = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" // OAEP, SHA-1 digest + MGF1-SHA1
	KeyRSAOAEP11    = "http://www.w3.org/2009/xmlenc11#rsa-oaep"        // OAEP, SHA-256 digest, MGF1-SHA256 (declared)
	MGF1SHA256      = "http://www.w3.org/2009/xmlenc11#mgf1sha256"
	DigestSHA1      = "http://www.w3.org/2000/09/xmldsig#sha1"
	DigestSHA256    = "http://www.w3.org/2001/04/xmlenc#sha256"

	TypeElement = "http://www.w3.org/2001/04/xmlenc#Element"
)

// Encryption describes how to encrypt assertions for one SP.
type Encryption struct {
	Cert *x509.Certificate
	// Method is the data encryption algorithm URI (default AES-256-GCM).
	Method string
	// KeyTransport is the key transport URI (default rsa-oaep-mgf1p, the
	// most widely supported).
	KeyTransport string
}

// EncryptionMethods lists supported data encryption algorithms with labels.
var EncryptionMethods = [][2]string{
	{EncAES256GCM, "AES-256-GCM (recommended)"},
	{EncAES128GCM, "AES-128-GCM"},
	{EncAES256CBC, "AES-256-CBC (legacy SPs)"},
	{EncAES128CBC, "AES-128-CBC (legacy SPs)"},
}

// KeyTransports lists supported key transport algorithms with labels.
var KeyTransports = [][2]string{
	{KeyRSAOAEPMGF1P, "RSA-OAEP with SHA-1 (rsa-oaep-mgf1p, widest support)"},
	{KeyRSAOAEP11, "RSA-OAEP with SHA-256 (xmlenc11#rsa-oaep, MGF1-SHA256)"},
}

// EncryptAssertion wraps an (already signed) assertion in
// saml:EncryptedAssertion using XML Encryption.
func EncryptAssertion(assertion *Node, enc Encryption) (*Node, error) {
	return encryptElement(assertion, "saml:EncryptedAssertion", enc)
}

// encryptElement encrypts n (as standalone canonical XML, so it carries its
// own namespace declarations and parses on its own after decryption) and
// returns <wrapper><xenc:EncryptedData Type="#Element">…</wrapper>. Every
// call uses a fresh content key and IV; the EncryptedKey sits inside
// EncryptedData/ds:KeyInfo, where every common SP library looks for it.
func encryptElement(n *Node, wrapper string, enc Encryption) (*Node, error) {
	if enc.Cert == nil {
		return nil, errors.New("saml: no encryption certificate configured for this SP")
	}
	pub, ok := enc.Cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("saml: encryption certificate must contain an RSA key")
	}
	method := enc.Method
	if method == "" {
		method = EncAES256GCM
	}
	transport := enc.KeyTransport
	if transport == "" {
		transport = KeyRSAOAEPMGF1P
	}

	keyLen := 32
	if method == EncAES128CBC || method == EncAES128GCM {
		keyLen = 16
	}
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	plaintext := []byte(n.Canonical())
	cipherValue, err := encryptData(method, key, plaintext)
	if err != nil {
		return nil, err
	}

	var h hash.Hash
	digest := DigestSHA1
	switch transport {
	case KeyRSAOAEPMGF1P:
		h = sha1.New()
	case KeyRSAOAEP11:
		h, digest = sha256.New(), DigestSHA256
	default:
		return nil, fmt.Errorf("saml: unsupported key transport %q", transport)
	}
	// Go's OAEP uses the same hash for the digest and MGF1. For
	// rsa-oaep-mgf1p that is SHA-1/SHA-1 as the spec requires; for
	// xmlenc11#rsa-oaep we declare MGF1-SHA256 explicitly below.
	encKey, err := rsa.EncryptOAEP(h, rand.Reader, pub, key, nil)
	if err != nil {
		return nil, err
	}
	keyMethod := El("xenc:EncryptionMethod", "Algorithm", transport).Add(El("ds:DigestMethod", "Algorithm", digest))
	if transport == KeyRSAOAEP11 {
		keyMethod.Add(El("xenc11:MGF", "Algorithm", MGF1SHA256))
	}

	b64 := base64.StdEncoding.EncodeToString
	encryptedKey := El("xenc:EncryptedKey").Add(
		keyMethod,
		El("ds:KeyInfo").Add(El("ds:X509Data").Add(El("ds:X509Certificate").T(b64(enc.Cert.Raw)))),
		El("xenc:CipherData").Add(El("xenc:CipherValue").T(b64(encKey))),
	)
	encData := El("xenc:EncryptedData", "Type", TypeElement).Add(
		El("xenc:EncryptionMethod", "Algorithm", method),
		El("ds:KeyInfo").Add(encryptedKey),
		El("xenc:CipherData").Add(El("xenc:CipherValue").T(b64(cipherValue))),
	)
	return El(wrapper).Add(encData), nil
}

func encryptData(method string, key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	switch method {
	case EncAES128GCM, EncAES256GCM:
		gcm, err := cipher.NewGCM(block) // 12-byte IV, 16-byte tag
		if err != nil {
			return nil, err
		}
		iv := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		return gcm.Seal(iv, iv, plaintext, nil), nil // IV || ciphertext || tag
	case EncAES128CBC, EncAES256CBC:
		// XML Encryption padding: the last byte is the pad length; PKCS#7
		// bytes satisfy that and are accepted everywhere.
		pad := aes.BlockSize - len(plaintext)%aes.BlockSize
		buf := make([]byte, len(plaintext)+pad)
		copy(buf, plaintext)
		for i := len(plaintext); i < len(buf); i++ {
			buf[i] = byte(pad)
		}
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(buf, buf)
		return append(iv, buf...), nil
	}
	return nil, fmt.Errorf("saml: unsupported encryption method %q", method)
}

// DecryptAssertion reverses EncryptAssertion given the SP private key. It is
// used by tests and by anyone wanting to inspect what an SP receives.
func DecryptAssertion(method, transport string, encKey, cipherValue []byte, priv *rsa.PrivateKey) ([]byte, error) {
	var h hash.Hash = sha1.New()
	if transport == KeyRSAOAEP11 {
		h = sha256.New()
	}
	key, err := rsa.DecryptOAEP(h, nil, priv, encKey, nil)
	if err != nil {
		return nil, err
	}
	return decryptContent(method, key, cipherValue)
}
