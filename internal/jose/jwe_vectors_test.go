package jose

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"
)

// The vectors are made by testdata/gen_jwe_vectors.py with Python's
// cryptography primitives, independently of this package. Regenerate them
// with `python3 -I gen_jwe_vectors.py .` inside testdata.
func TestJWEVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/jwe_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Key     string `json:"key"`
		Vectors []struct {
			Name, Token, Plaintext string
			Valid                  bool
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(file.Key))
	if block == nil {
		t.Fatal("no PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := k.(*rsa.PrivateKey)
	valid := 0
	for _, v := range file.Vectors {
		got, err := DecryptJWE(v.Token, key)
		switch {
		case v.Valid && err != nil:
			t.Errorf("%s: refused: %v", v.Name, err)
		case v.Valid && string(got) != v.Plaintext:
			t.Errorf("%s: plaintext %q, want %q", v.Name, got, v.Plaintext)
		case !v.Valid && err == nil:
			t.Errorf("%s: accepted, plaintext %q", v.Name, got)
		}
		if v.Valid {
			valid++
		}
	}
	// Every key management algorithm with every content encryption.
	if want := len(JWEAlgs) * len(JWEEncs); valid < want {
		t.Errorf("%d valid vectors, want at least %d", valid, want)
	}
}
