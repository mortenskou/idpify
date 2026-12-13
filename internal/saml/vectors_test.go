package saml

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"regexp"
	"strings"
	"testing"
)

type vectorFile struct {
	Certs   map[string]string `json:"certs"`
	Vectors []struct {
		Name string `json:"name"`
		Key  string `json:"key"`
		XML  string `json:"xml"`
	} `json:"vectors"`
}

// TestIndependentVectors verifies messages signed by libxml2's C14N (via
// lxml) and Python's cryptography package; see testdata/gen_vectors.py.
// Spec: saml / Vectors from an independent signer
// Spec: saml / Independently signed message with literal whitespace
func TestIndependentVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	for _, v := range vf.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			cert, err := ParseCertificate(vf.Certs[v.Key])
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyXMLSignature([]byte(v.XML), cert); err != nil {
				t.Fatalf("valid signature rejected: %v", err)
			}
			// Any change to signed content must break it.
			tampered := strings.Replace(v.XML, "http://sp.test/metadata", "http://sp.evil/metadata", 1)
			if err := VerifyXMLSignature([]byte(tampered), cert); err == nil {
				t.Fatal("tampered message accepted")
			}
			// The other key must not verify it.
			other := map[string]string{"rsa": "ec", "ec": "rsa"}[v.Key]
			oc, _ := ParseCertificate(vf.Certs[other])
			if err := VerifyXMLSignature([]byte(v.XML), oc); err == nil {
				t.Fatal("wrong key accepted")
			}
		})
	}
}

// Spec: saml / Signature wrapping
func TestSignatureWrapping(t *testing.T) {
	b, _ := os.ReadFile("testdata/vectors.json")
	var vf vectorFile
	json.Unmarshal(b, &vf)
	cert, _ := ParseCertificate(vf.Certs["rsa"])
	orig := vf.Vectors[0].XML // signed AuthnRequest with ID _a1
	orig = strings.TrimPrefix(orig, `<?xml version='1.0' encoding='UTF-8'?>`)
	inner := strings.TrimSpace(orig)
	sig := regexp.MustCompile(`(?s)<ds:Signature xmlns:ds="[^"]+">.*</ds:Signature>`).FindString(inner)
	if sig == "" {
		t.Fatal("no signature in vector")
	}

	// Attack 1: new root with a different ID carrying the original signature,
	// original element hidden inside an Extensions element.
	attack1 := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="http://evil.test/acs"><saml:Issuer>http://sp.test/metadata</saml:Issuer>` +
		sig + `<samlp:Extensions>` + inner + `</samlp:Extensions></samlp:AuthnRequest>`
	if err := VerifyXMLSignature([]byte(attack1), cert); err == nil {
		t.Fatal("wrapping attack 1 accepted")
	}
	// Attack 2: same ID on the forged root, original signed element nested.
	attack2 := strings.Replace(attack1, `ID="_evil"`, `ID="_a1"`, 1)
	if err := VerifyXMLSignature([]byte(attack2), cert); err == nil || !strings.Contains(err.Error(), "appears 2 times") {
		t.Fatalf("wrapping attack 2: %v", err)
	}
	// Two Signature elements.
	two := strings.Replace(inner, sig, sig+sig, 1)
	if err := VerifyXMLSignature([]byte(two), cert); err == nil {
		t.Fatal("double signature accepted")
	}
}

func TestVectorsParse(t *testing.T) {
	b, _ := os.ReadFile("testdata/vectors.json")
	var vf vectorFile
	json.Unmarshal(b, &vf)
	for _, v := range vf.Vectors {
		switch {
		case strings.HasPrefix(v.Name, "authn"):
			r, err := ParseAuthnRequest([]byte(v.XML))
			if err != nil || r.Issuer != "http://sp.test/metadata" || !r.HasXMLSignature {
				t.Errorf("%s: %+v %v", v.Name, r, err)
			}
		case strings.HasPrefix(v.Name, "logoutresp"):
			r, err := ParseLogoutResponse([]byte(v.XML))
			if err != nil || r.InResponseTo != "_req" {
				t.Errorf("%s: %+v %v", v.Name, r, err)
			}
		default:
			r, err := ParseLogoutRequest([]byte(v.XML))
			if err != nil || r.NameID.Value != "a&b@x.test" || r.SessionIndexes[0] != "_s<1>" {
				t.Errorf("%s: %+v %v", v.Name, r, err)
			}
		}
	}
}

// Spec: saml / Independently encrypted EncryptedID
// LogoutRequests whose EncryptedID was encrypted to a test IdP key and
// signed by Python's cryptography and lxml (testdata/gen_vectors.py).
func TestIndependentEncryptedIDVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Certs        map[string]string `json:"certs"`
		IdPKey       string            `json:"idp_key"`
		EncryptedIDs []struct {
			Name, XML, Expect, NameID, Format string
		} `json:"encrypted_ids"`
	}
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(vf.IdPKey))
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	idpKey := k.(*rsa.PrivateKey)
	cert, _ := ParseCertificate(vf.Certs["rsa"])
	if len(vf.EncryptedIDs) < 20 {
		t.Fatalf("only %d encrypted-ID vectors", len(vf.EncryptedIDs))
	}
	expects := map[string]int{}
	for _, v := range vf.EncryptedIDs {
		expects[v.Expect]++
		t.Run(v.Name, func(t *testing.T) {
			if err := VerifyXMLSignature([]byte(v.XML), cert); err != nil {
				t.Fatalf("signature: %v", err)
			}
			r, err := ParseLogoutRequest([]byte(v.XML))
			if err != nil {
				t.Fatal(err)
			}
			if !r.HasEncryptedID() || r.SessionIndexes[0] != "_s9" {
				t.Fatalf("parsed %+v", r)
			}
			err = r.DecryptNameID(rsaID(t, 0).key, idpKey) // the IdP's other key is tried first
			switch v.Expect {
			case "ok":
				if err != nil || r.NameID.Value != v.NameID || r.NameID.Format != v.Format {
					t.Fatalf("NameID %+v, %v; want %s", r.NameID, err, v.NameID)
				}
			case "decrypt":
				wantErr(t, err, "could not decrypt the NameID")
			case "algorithm":
				wantErr(t, err, "rsa-1_5")
			default:
				t.Fatalf("unknown expectation %q", v.Expect)
			}
			if v.Expect != "ok" && r.NameID.Value != "" {
				t.Fatal("NameID set by a refused EncryptedID")
			}
		})
	}
	if expects["ok"] < 16 || expects["decrypt"] < 2 || expects["algorithm"] < 1 {
		t.Fatalf("vector mix %v", expects)
	}
}

// Spec: saml / Independently signed SOAP LogoutRequest
// LogoutRequests in SOAP envelopes signed by lxml (libxml2 C14N) and
// Python's cryptography, with exclusive and inclusive canonicalization and
// namespaces declared on the Envelope (testdata/gen_vectors.py).
func TestIndependentSOAPVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Certs map[string]string `json:"certs"`
		SOAP  []struct {
			Name, XML, Expect, NameID string
			SessionIndex              string `json:"session_index"`
		} `json:"soap"`
	}
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	cert, _ := ParseCertificate(vf.Certs["rsa"])
	other, _ := ParseCertificate(vf.Certs["ec"])
	expects := map[string]int{}
	for _, v := range vf.SOAP {
		expects[v.Expect]++
		t.Run(v.Name, func(t *testing.T) {
			m, err := ParseSOAP([]byte(v.XML))
			if err != nil {
				t.Fatal(err)
			}
			err = m.VerifySignature(cert)
			switch v.Expect {
			case "ok":
				if err != nil {
					t.Fatalf("valid signature rejected: %v", err)
				}
				r, err := m.LogoutRequest()
				if err != nil || r.Issuer != "http://sp.test/metadata" || r.NameID.Value != v.NameID ||
					len(r.SessionIndexes) != 1 || r.SessionIndexes[0] != v.SessionIndex {
					t.Fatalf("read %+v %v", r, err)
				}
				// Any change to the signed element must break it.
				m2, err := ParseSOAP([]byte(strings.Replace(v.XML, "http://sp.test/metadata", "http://sp.evil/metadata", 1)))
				if err != nil {
					t.Fatal(err)
				}
				if m2.VerifySignature(cert) == nil {
					t.Fatal("tampered Issuer accepted")
				}
				if m.VerifySignature(other) == nil {
					t.Fatal("wrong key accepted")
				}
			case "tampered":
				wantErr(t, err, "digest mismatch")
			default:
				t.Fatalf("unknown expectation %q", v.Expect)
			}
		})
	}
	if expects["ok"] < 3 || expects["tampered"] < 3 {
		t.Fatalf("vector mix %v", expects)
	}
}
