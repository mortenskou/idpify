package jose

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestClientKeysX5C reads the JWKs with x5c made by Python's cryptography
// (internal/mtls/testdata/gen_mtls_vectors.py).
func TestClientKeysX5C(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../mtls/testdata/mtls_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		JWKS []struct {
			Name  string
			Valid bool
			JWK   json.RawMessage
			Cert  struct{ Cert string }
		} `json:"jwks"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var good []json.RawMessage
	for _, v := range doc.JWKS {
		der, _ := base64.StdEncoding.DecodeString(v.Cert.Cert)
		ks, err := ParseClientKeys([]byte(`{"keys":[` + string(v.JWK) + `]}`))
		// Spec: oauth-clients / x5c with another key
		if !v.Valid {
			if err == nil || !strings.Contains(err.Error(), "x5c") {
				t.Errorf("%s: accepted (%v)", v.Name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if !ks.HasCertificate(der) {
			t.Errorf("%s: its certificate is not found", v.Name)
		}
		good = append(good, v.JWK)
	}
	// A set of both keys holds both certificates and nothing else.
	ks, err := ParseClientKeys([]byte(`{"keys":[` + string(good[0]) + `,` + string(good[1]) + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range doc.JWKS[:2] {
		der, _ := base64.StdEncoding.DecodeString(v.Cert.Cert)
		if !ks.HasCertificate(der) {
			t.Errorf("%s not in the set", v.Name)
		}
		if ks.HasCertificate(append(der[:len(der):len(der)], 0)) || ks.HasCertificate(nil) {
			t.Error("another byte string matched")
		}
	}
	// Malformed x5c values are refused.
	var m map[string]any
	json.Unmarshal(good[0], &m)
	for _, bad := range []any{"not-a-list", []any{}, []any{"!!"}, []any{base64.StdEncoding.EncodeToString([]byte("not DER"))}, []any{1}} {
		m["x5c"] = bad
		raw, _ := json.Marshal(map[string]any{"keys": []any{m}})
		if _, err := ParseClientKeys(raw); err == nil || !strings.Contains(err.Error(), "x5c") {
			t.Errorf("x5c %v: %v", bad, err)
		}
	}
	// A key without x5c holds no certificate.
	delete(m, "x5c")
	raw, _ := json.Marshal(map[string]any{"keys": []any{m}})
	ks, err = ParseClientKeys(raw)
	der, _ := base64.StdEncoding.DecodeString(doc.JWKS[0].Cert.Cert)
	if err != nil || ks.HasCertificate(der) {
		t.Errorf("key without x5c: %v", err)
	}
}
