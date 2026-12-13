package webauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/mortenskou/idpify/internal/cbor"
)

// softAuthenticator emulates a platform authenticator with an ES256 key.
type softAuthenticator struct {
	key   *ecdsa.PrivateKey
	id    []byte
	count uint32
}

func (a *softAuthenticator) authData(rpID string, flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte{}, h[:]...)
	if attested {
		flags |= FlagAT
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, a.count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.id)))
		b = append(b, a.id...)
		x := a.key.X.FillBytes(make([]byte, 32))
		y := a.key.Y.FillBytes(make([]byte, 32))
		b = cbor.Append(b, cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, x}, {-3, y}})
	}
	return b
}

func mkClientData(typ string, chal []byte, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": B64.EncodeToString(chal), "origin": origin})
	return b
}

func TestCeremonies(t *testing.T) {
	rp := RP{ID: "localhost", Name: "Test", Origins: []string{"http://localhost:8080"}}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a := &softAuthenticator{key: key, id: []byte("cred-1")}

	chal := NewChallenge()
	att := cbor.Append(nil, cbor.OrderedMap{{"fmt", "none"}, {"attStmt", cbor.OrderedMap{}}, {"authData", a.authData("localhost", FlagUP|FlagUV, true)}})
	cred, err := rp.VerifyRegistration(chal, mkClientData("webauthn.create", chal, "http://localhost:8080"), att, false)
	if err != nil {
		t.Fatal(err)
	}
	if !cred.UserVerified || string(cred.ID) != "cred-1" {
		t.Fatalf("bad credential %+v", cred)
	}

	// Wrong origin must fail.
	if _, err := rp.VerifyRegistration(chal, mkClientData("webauthn.create", chal, "https://evil.test"), att, false); err == nil {
		t.Fatal("wrong origin accepted")
	}

	// Authenticate.
	a.count = 1
	chal2 := NewChallenge()
	ad := a.authData("localhost", FlagUP|FlagUV, false)
	cd := mkClientData("webauthn.get", chal2, "http://localhost:8080")
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
	res, err := rp.VerifyAssertion(chal2, cred, cd, ad, sig, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.SignCount != 1 || !res.UserVerified {
		t.Fatalf("bad result %+v", res)
	}
	// Replay with same counter must fail once stored count advanced.
	cred.SignCount = 1
	if _, err := rp.VerifyAssertion(chal2, cred, cd, ad, sig, false); err != ErrCloned {
		t.Fatalf("want ErrCloned, got %v", err)
	}
	// Tampered signature.
	cred.SignCount = 0
	sig[len(sig)-1] ^= 1
	if _, err := rp.VerifyAssertion(chal2, cred, cd, ad, sig, false); err == nil {
		t.Fatal("bad signature accepted")
	}
}
