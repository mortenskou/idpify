package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// loadOrCreateKey returns the RSA signing key and a self-signed certificate
// for it (used in SAML metadata). Both are persisted in dir unless dir is "".
func loadOrCreateKey(dir, commonName string) (*rsa.PrivateKey, []byte, error) {
	var key *rsa.PrivateKey
	keyPath := filepath.Join(dir, keyFile)
	certPath := filepath.Join(dir, certFile)
	if dir != "" {
		if b, err := os.ReadFile(keyPath); err == nil {
			blk, _ := pem.Decode(b)
			if blk == nil {
				return nil, nil, errors.New("signing_key.pem: no PEM block")
			}
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, nil, err
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, nil, errors.New("signing_key.pem: not an RSA key")
			}
			key = rk
			if cb, err := os.ReadFile(certPath); err == nil {
				if cblk, _ := pem.Decode(cb); cblk != nil {
					if c, err := x509.ParseCertificate(cblk.Bytes); err == nil {
						if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.Equal(&key.PublicKey) {
							return key, cblk.Bytes, nil
						}
					}
				}
			}
		}
	}
	if key == nil {
		var err error
		if key, err = newRSAKey(); err != nil {
			return nil, nil, err
		}
	}
	der, err := selfSignedCert(key, commonName)
	if err != nil {
		return nil, nil, err
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, err
		}
		kb, _ := x509.MarshalPKCS8PrivateKey(key)
		if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return nil, nil, err
		}
	}
	return key, der, nil
}

// selfSignedCert makes the self-signed certificate published for a signing
// key.
func selfSignedCert(key *rsa.PrivateKey, commonName string) ([]byte, error) {
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"idpify"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	return x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
}

// SelfSignedTLS returns (and persists) a TLS certificate for host.
func SelfSignedTLS(dir, host string) (tls.Certificate, error) {
	certPath := filepath.Join(dir, "tls_cert.pem")
	keyPath := filepath.Join(dir, "tls_key.pem")
	if dir != "" {
		if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			return c, nil
		}
	}
	key, err := newRSAKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	if dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(certPath, certPEM, 0o644)
		_ = os.WriteFile(keyPath, keyPEM, 0o600)
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// loadConfiguredKey reads the signing key and certificate named in the
// configuration (signing.key, signing.certificate). The key is a PEM
// PKCS#8 or PKCS#1 RSA key of at least 2048 bits, and the certificate must
// be for that key. Nothing is generated or written.
func loadConfiguredKey(keyPath, certPath string) (*rsa.PrivateKey, []byte, error) {
	fail := func(path, format string, a ...any) (*rsa.PrivateKey, []byte, error) {
		return nil, nil, fmt.Errorf("signing key %s: %s", path, fmt.Sprintf(format, a...))
	}
	b, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("signing key: %w", err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return fail(keyPath, "no PEM block")
	}
	var parsed any
	if blk.Type == "RSA PRIVATE KEY" {
		parsed, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	} else {
		parsed, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return fail(keyPath, "%v", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return fail(keyPath, "not an RSA key (%T)", parsed)
	}
	if key.N.BitLen() < 2048 {
		return fail(keyPath, "RSA key has %d bits, at least 2048 are needed", key.N.BitLen())
	}
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("signing certificate: %w", err)
	}
	cblk, _ := pem.Decode(cb)
	if cblk == nil {
		return nil, nil, fmt.Errorf("signing certificate %s: no PEM block", certPath)
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("signing certificate %s: %w", certPath, err)
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return nil, nil, fmt.Errorf("signing certificate %s does not match the key in %s", certPath, keyPath)
	}
	return key, cblk.Bytes, nil
}

// newRSAKey makes a 2048-bit RSA signing key. Every RSA key the server
// makes for itself comes from here; the package's tests replace it once,
// in TestMain, with a faster source of distinct keys (fastRSAKeys).
var newRSAKey = func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) }
