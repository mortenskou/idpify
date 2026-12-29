package mtls

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectorCert struct {
	Name, Cert, Subject string
	SANs                map[string][]string `json:"sans"`
	X5T                 string              `json:"x5t_s256"`
}

func loadVectors(t *testing.T) (certs []vectorCert) {
	t.Helper()
	b, err := os.ReadFile("testdata/mtls_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Certificates []vectorCert `json:"certificates"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Certificates
}

func parseCert(t *testing.T, b64 string) *x509.Certificate {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestMTLSVectors checks the parser, the matching and the thumbprint
// against certificates and RFC 4514 strings made by Python's cryptography.
func TestMTLSVectors(t *testing.T) {
	t.Parallel()
	certs := loadVectors(t)
	if len(certs) < 8 {
		t.Fatalf("%d vectors", len(certs))
	}
	for i, v := range certs {
		c := parseCert(t, v.Cert)
		dn, err := ParseDN(v.Subject)
		if err != nil {
			t.Errorf("%s: ParseDN(%q): %v", v.Name, v.Subject, err)
			continue
		}
		if !SubjectMatches(c, dn) {
			t.Errorf("%s: %q does not match its certificate", v.Name, v.Subject)
		}
		// No other certificate's subject matches, except an equal one.
		for j, w := range certs {
			if j != i && w.Subject != v.Subject && SubjectMatches(parseCert(t, w.Cert), dn) {
				t.Errorf("%s: %q matches %s", v.Name, v.Subject, w.Name)
			}
		}
		if got := Thumbprint(c); got != v.X5T {
			t.Errorf("%s: thumbprint %s, want %s", v.Name, got, v.X5T)
		}
		for kind, vals := range v.SANs {
			for _, val := range vals {
				if !SANMatches(c, kind, val) {
					t.Errorf("%s: SAN %s %q not found", v.Name, kind, val)
				}
			}
			if SANMatches(c, kind, "x"+strings.Join(vals, "")) {
				t.Errorf("%s: an unknown %s SAN matches", v.Name, kind)
			}
		}
	}
}

func TestParseDN(t *testing.T) {
	t.Parallel()
	plain := parseCert(t, loadVectors(t)[0].Cert) // CN=svc,O=Example
	for _, s := range []string{"CN=svc,O=Example", "cn=svc, o=Example", " CN = svc ,O=Example ", "CN=svc;O=Example", "2.5.4.3=svc,2.5.4.10=Example", "CN=\\73vc,O=Example"} {
		dn, err := ParseDN(s)
		if err != nil {
			t.Errorf("ParseDN(%q): %v", s, err)
			continue
		}
		if !SubjectMatches(plain, dn) {
			t.Errorf("%q does not match CN=svc,O=Example", s)
		}
	}
	for _, s := range []string{"O=Example,CN=svc", "CN=Svc,O=Example", "CN=svc", "CN=svc,O=Example,C=DK", "CN=svc+O=Example"} {
		dn, err := ParseDN(s)
		if err != nil {
			t.Errorf("ParseDN(%q): %v", s, err)
			continue
		}
		if SubjectMatches(plain, dn) {
			t.Errorf("%q matches CN=svc,O=Example", s)
		}
	}
	for _, s := range []string{"", "CN", "CN=svc,", ",CN=svc", "=svc", "CN=svc,=x", "XX=svc", "CN=a\\", "CN=a\\zz", "CN=#0403", "1.2..3=x", "CN=a\"b", "CN=svc\x00"} {
		if _, err := ParseDN(s); err == nil {
			t.Errorf("ParseDN(%q) accepted", s)
		}
	}
}

func TestSANMatchesIP(t *testing.T) {
	t.Parallel()
	var sans vectorCert
	for _, v := range loadVectors(t) {
		if v.Name == "sans" {
			sans = v
		}
	}
	c := parseCert(t, sans.Cert)
	// Addresses compare as addresses, not as strings.
	for _, ip := range []string{"192.0.2.7", "2001:0db8:0:0:0:0:0:7", "::ffff:192.0.2.7"} {
		if !SANMatches(c, "ip", ip) {
			t.Errorf("ip %s not found", ip)
		}
	}
	if SANMatches(c, "ip", "not an address") || SANMatches(c, "ip", "192.0.2.8") || SANMatches(c, "other", "svc") {
		t.Error("a wrong SAN matched")
	}
	if !SANMatches(c, "dns", "SVC.example.test") {
		t.Error("DNS names compare without regard to case")
	}
}
