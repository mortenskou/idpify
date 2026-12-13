package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/mortenskou/idpify/internal/cbor"
)

const (
	testOrigin = "https://idp.example.test:8443"
	testRPID   = "idp.example.test"
)

var testRP = RP{ID: testRPID, Name: "Test IdP", Origins: []string{testOrigin, "http://localhost:8080"}}

// authKey is a software authenticator key for one COSE algorithm, built with
// the standard library only.
type authKey struct {
	name string
	alg  int64
	cose []byte              // COSE_Key as the authenticator would send it
	pkix []byte              // the same public key as PKIX DER, encoded by crypto/x509
	sign func([]byte) []byte // WebAuthn signature over authData || SHA-256(clientDataJSON)
}

var (
	authKeysOnce sync.Once
	authKeys     []authKey
)

func testKeys(t *testing.T) []authKey {
	t.Helper()
	authKeysOnce.Do(func() {
		must := func(b []byte, err error) []byte {
			if err != nil {
				panic(err)
			}
			return b
		}

		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		ecPub, err := ec.PublicKey.ECDH()
		if err != nil {
			panic(err)
		}
		point := ecPub.Bytes() // 0x04 || X || Y
		authKeys = append(authKeys, authKey{
			name: "ES256", alg: AlgES256,
			cose: cbor.Append(nil, cbor.OrderedMap{{1, 2}, {3, AlgES256}, {-1, 1}, {-2, point[1:33]}, {-3, point[33:65]}}),
			pkix: must(x509.MarshalPKIXPublicKey(&ec.PublicKey)),
			sign: func(data []byte) []byte {
				d := sha256.Sum256(data)
				return must(ecdsa.SignASN1(rand.Reader, ec, d[:]))
			},
		})

		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		authKeys = append(authKeys, authKey{
			name: "RS256", alg: AlgRS256,
			cose: cbor.Append(nil, cbor.OrderedMap{{1, 3}, {3, AlgRS256}, {-1, rk.N.Bytes()}, {-2, big.NewInt(int64(rk.E)).Bytes()}}),
			pkix: must(x509.MarshalPKIXPublicKey(&rk.PublicKey)),
			sign: func(data []byte) []byte {
				d := sha256.Sum256(data)
				return must(rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, d[:]))
			},
		})

		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		authKeys = append(authKeys, authKey{
			name: "EdDSA", alg: AlgEdDSA,
			cose: cbor.Append(nil, cbor.OrderedMap{{1, 1}, {3, AlgEdDSA}, {-1, 6}, {-2, []byte(edPub)}}),
			pkix: must(x509.MarshalPKIXPublicKey(edPub)),
			sign: func(data []byte) []byte { return ed25519.Sign(edPriv, data) },
		})
	})
	return authKeys
}

var testAAGUID = []byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf}

// mkAuthData builds authenticator data. Attested credential data is included
// when credID is non-nil (the caller sets FlagAT), extensions when ext is.
func mkAuthData(rpID string, flags byte, count uint32, credID, cose, ext []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	b := append([]byte{}, h[:]...)
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, count)
	if credID != nil {
		b = append(b, testAAGUID...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(credID)))
		b = append(b, credID...)
		b = append(b, cose...)
	}
	return append(b, ext...)
}

func mkAttestation(authData []byte) []byte {
	return cbor.Append(nil, cbor.OrderedMap{{"fmt", "none"}, {"attStmt", cbor.OrderedMap{}}, {"authData", authData}})
}

func signAssertion(k authKey, authData, clientData []byte) []byte {
	h := sha256.Sum256(clientData)
	return k.sign(append(append([]byte{}, authData...), h[:]...))
}

func wantErr(t *testing.T, name string, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want error containing %q", name, substr)
	} else if !strings.Contains(err.Error(), substr) {
		t.Errorf("%s: error %q, want it to contain %q", name, err, substr)
	}
}

// ---- Full ceremonies for each supported algorithm ----

func TestRegistrationAndAssertionAllAlgorithms(t *testing.T) {
	for _, k := range testKeys(t) {
		t.Run(k.name, func(t *testing.T) {
			credID := []byte("credential-" + k.name)
			chal := NewChallenge()
			ad := mkAuthData(testRPID, FlagUP|FlagUV|FlagBE|FlagAT, 3, credID, k.cose, nil)
			cred, err := testRP.VerifyRegistration(chal, mkClientData("webauthn.create", chal, testOrigin), mkAttestation(ad), true)
			if err != nil {
				t.Fatal(err)
			}
			want := &Credential{ID: credID, PublicKey: k.pkix, Alg: k.alg, SignCount: 3, AAGUID: testAAGUID, UserVerified: true, BackupEligible: true}
			if !reflect.DeepEqual(cred, want) {
				t.Fatalf("credential\n got %+v\nwant %+v", cred, want)
			}
			// The stored key is standard PKIX that crypto/x509 reads back.
			if _, err := x509.ParsePKIXPublicKey(cred.PublicKey); err != nil {
				t.Errorf("stored public key: %v", err)
			}

			// Assertion with a higher counter.
			chal2 := NewChallenge()
			cd := mkClientData("webauthn.get", chal2, testOrigin)
			aad := mkAuthData(testRPID, FlagUP|FlagUV, 4, nil, nil, nil)
			sig := signAssertion(k, aad, cd)
			res, err := testRP.VerifyAssertion(chal2, cred, cd, aad, sig, true)
			if err != nil {
				t.Fatal(err)
			}
			if *res != (AssertionResult{SignCount: 4, UserVerified: true}) {
				t.Errorf("result %+v", res)
			}
			if cred.SignCount != 3 {
				t.Error("VerifyAssertion modified the credential")
			}

			// Every signature bit matters (ECDSA may also fail to parse).
			for _, i := range []int{0, len(sig) / 2, len(sig) - 1} {
				bad := append([]byte{}, sig...)
				bad[i] ^= 0x01
				_, err := testRP.VerifyAssertion(chal2, cred, cd, aad, bad, true)
				wantErr(t, "flipped signature bit", err, "invalid signature")
			}
			for name, bad := range map[string][]byte{"empty": nil, "truncated": sig[:len(sig)-1], "extended": append(append([]byte{}, sig...), 0)} {
				_, err := testRP.VerifyAssertion(chal2, cred, cd, aad, bad, true)
				wantErr(t, name+" signature", err, "invalid signature")
			}

			// The signature covers the authenticator data...
			tampered := mkAuthData(testRPID, FlagUP|FlagUV, 5, nil, nil, nil)
			_, err = testRP.VerifyAssertion(chal2, cred, cd, tampered, sig, true)
			wantErr(t, "authenticator data changed after signing", err, "invalid signature")
			// ...and the client data (here: same fields, different bytes).
			cd2 := append(append([]byte{}, cd...), ' ')
			_, err = testRP.VerifyAssertion(chal2, cred, cd2, aad, sig, true)
			wantErr(t, "client data changed after signing", err, "invalid signature")

			// A signature by any other key is rejected, same algorithm or not.
			for _, o := range testKeys(t) {
				if o.name == k.name {
					continue
				}
				_, err := testRP.VerifyAssertion(chal2, cred, cd, aad, signAssertion(o, aad, cd), true)
				wantErr(t, "signed by "+o.name+" key", err, "invalid signature")
			}
		})
	}
}

func TestAssertionWrongKeySameAlgorithm(t *testing.T) {
	k := testKeys(t)[0]
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chal := NewChallenge()
	cd := mkClientData("webauthn.get", chal, testOrigin)
	ad := mkAuthData(testRPID, FlagUP, 1, nil, nil, nil)
	h := sha256.Sum256(cd)
	d := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, other, d[:])
	_, err := testRP.VerifyAssertion(chal, &Credential{PublicKey: k.pkix}, cd, ad, sig, false)
	wantErr(t, "other P-256 key", err, "invalid signature")
}

// ---- Client data ----

func TestClientDataChecks(t *testing.T) {
	k := testKeys(t)[0]
	chal := []byte("0123456789abcdef0123456789abcdef")
	regAD := mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte("id"), k.cose, nil)
	att := mkAttestation(regAD)
	getAD := mkAuthData(testRPID, FlagUP, 0, nil, nil, nil)
	cred := &Credential{PublicKey: k.pkix}

	raw := func(typ, challenge, origin string, extra string) []byte {
		return []byte(`{"type":"` + typ + `","challenge":"` + challenge + `","origin":"` + origin + `"` + extra + `}`)
	}
	b64 := B64.EncodeToString(chal)
	otherChal := B64.EncodeToString([]byte("another challenge, same length.."))

	cases := []struct {
		name string
		cd   func(typ string) []byte
		want string // "" = accepted
	}{
		{"valid", func(typ string) []byte { return raw(typ, b64, testOrigin, "") }, ""},
		{"second configured origin", func(typ string) []byte { return raw(typ, b64, "http://localhost:8080", "") }, ""},
		{"crossOrigin false", func(typ string) []byte { return raw(typ, b64, testOrigin, `,"crossOrigin":false`) }, ""},
		{"unknown members ignored", func(typ string) []byte {
			return raw(typ, b64, testOrigin, `,"tokenBinding":{"status":"supported"},"other_keys_can_be_added_here":"x"`)
		}, ""},
		{"padded base64url challenge", func(typ string) []byte { return raw(typ, base64.URLEncoding.EncodeToString(chal), testOrigin, "") }, ""},

		{"not json", func(string) []byte { return []byte("not json") }, "bad clientDataJSON"},
		{"empty", func(string) []byte { return nil }, "bad clientDataJSON"},
		{"json array", func(string) []byte { return []byte(`[]`) }, "bad clientDataJSON"},
		{"type of wrong json type", func(string) []byte { return []byte(`{"type":1}`) }, "bad clientDataJSON"},
		{"empty object", func(string) []byte { return []byte(`{}`) }, "clientData type"},
		{"type of the other ceremony", func(typ string) []byte {
			if typ == "webauthn.create" {
				return raw("webauthn.get", b64, testOrigin, "")
			}
			return raw("webauthn.create", b64, testOrigin, "")
		}, "clientData type"},
		{"type case differs", func(typ string) []byte { return raw(strings.ToUpper(typ), b64, testOrigin, "") }, "clientData type"},
		{"unknown type", func(string) []byte { return raw("payment.get", b64, testOrigin, "") }, "clientData type"},
		{"different challenge", func(typ string) []byte { return raw(typ, otherChal, testOrigin, "") }, "challenge mismatch"},
		{"challenge prefix", func(typ string) []byte { return raw(typ, B64.EncodeToString(chal[:31]), testOrigin, "") }, "challenge mismatch"},
		{"challenge with suffix", func(typ string) []byte { return raw(typ, B64.EncodeToString(append(chal[:32:32], 0)), testOrigin, "") }, "challenge mismatch"},
		{"empty challenge", func(typ string) []byte { return raw(typ, "", testOrigin, "") }, "challenge mismatch"},
		{"challenge not base64", func(typ string) []byte { return raw(typ, "!!!not base64!!!", testOrigin, "") }, "challenge mismatch"},
		{"challenge missing", func(typ string) []byte { return []byte(`{"type":"` + typ + `","origin":"` + testOrigin + `"}`) }, "challenge mismatch"},
		{"foreign origin", func(typ string) []byte { return raw(typ, b64, "https://evil.example", "") }, `origin "https://evil.example" not allowed`},
		{"origin with other port", func(typ string) []byte { return raw(typ, b64, "https://idp.example.test:9443", "") }, "not allowed"},
		{"origin without port", func(typ string) []byte { return raw(typ, b64, "https://idp.example.test", "") }, "not allowed"},
		{"origin with other scheme", func(typ string) []byte { return raw(typ, b64, "http://idp.example.test:8443", "") }, "not allowed"},
		{"origin with trailing slash", func(typ string) []byte { return raw(typ, b64, testOrigin+"/", "") }, "not allowed"},
		{"origin is a subdomain", func(typ string) []byte { return raw(typ, b64, "https://x.idp.example.test:8443", "") }, "not allowed"},
		{"origin with upper case", func(typ string) []byte { return raw(typ, b64, "https://IDP.example.test:8443", "") }, "not allowed"},
		{"origin missing", func(typ string) []byte { return []byte(`{"type":"` + typ + `","challenge":"` + b64 + `"}`) }, `origin "" not allowed`},
		{"cross origin", func(typ string) []byte { return raw(typ, b64, testOrigin, `,"crossOrigin":true`) }, "cross-origin"},
	}
	for _, c := range cases {
		// Registration.
		cred1, err := testRP.VerifyRegistration(chal, c.cd("webauthn.create"), att, false)
		if c.want == "" {
			if err != nil || cred1 == nil {
				t.Errorf("registration, %s: %v", c.name, err)
			}
		} else {
			wantErr(t, "registration, "+c.name, err, c.want)
			if cred1 != nil {
				t.Errorf("registration, %s: credential returned with error", c.name)
			}
		}
		// Assertion (signed over exactly the client data presented).
		cd := c.cd("webauthn.get")
		res, err := testRP.VerifyAssertion(chal, cred, cd, getAD, signAssertion(k, getAD, cd), false)
		if c.want == "" {
			if err != nil || res == nil {
				t.Errorf("assertion, %s: %v", c.name, err)
			}
		} else {
			wantErr(t, "assertion, "+c.name, err, c.want)
			if res != nil {
				t.Errorf("assertion, %s: result returned with error", c.name)
			}
		}
	}

	// The error for a bad origin lists what is configured, to help fix setups.
	_, err := testRP.VerifyRegistration(chal, raw("webauthn.create", b64, "https://evil.example", ""), att, false)
	wantErr(t, "origin hint", err, "configured: "+testOrigin+", http://localhost:8080")

	// A relying party without origins accepts nothing.
	_, err = RP{ID: testRPID}.VerifyRegistration(chal, raw("webauthn.create", b64, testOrigin, ""), att, false)
	wantErr(t, "no origins configured", err, "not allowed")
}

// ---- Authenticator data ----

func TestRegistrationAuthenticatorDataChecks(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	cd := mkClientData("webauthn.create", chal, testOrigin)
	id := []byte("cred-id")
	ext := cbor.Append(nil, cbor.OrderedMap{{"credProtect", 2}})
	long := bytes.Repeat([]byte{7}, 1023)
	tooLong := bytes.Repeat([]byte{7}, 1024)

	valid := mkAuthData(testRPID, FlagUP|FlagAT, 0, id, k.cose, nil)
	zeroLen := mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte{}, k.cose, nil)
	lenBeyondData := append([]byte{}, valid[:37+16]...)
	lenBeyondData = append(lenBeyondData, 0x00, 0x40, 1, 2, 3) // claims 64 bytes, has 3

	cases := []struct {
		name      string
		authData  []byte
		requireUV bool
		want      string // "" = accepted
	}{
		{"minimal", valid, false, ""},
		{"user verified", mkAuthData(testRPID, FlagUP|FlagUV|FlagAT, 0, id, k.cose, nil), true, ""},
		{"backup flags", mkAuthData(testRPID, FlagUP|FlagBE|FlagBS|FlagAT, 0, id, k.cose, nil), false, ""},
		{"with extensions", mkAuthData(testRPID, FlagUP|FlagAT|FlagED, 0, id, k.cose, ext), false, ""},
		{"longest credential id", mkAuthData(testRPID, FlagUP|FlagAT, 0, long, k.cose, nil), false, ""},

		{"empty", nil, false, "authenticator data too short"},
		{"36 bytes", valid[:36], false, "authenticator data too short"},
		{"header only but AT set", valid[:37], false, "attested credential data truncated"},
		{"aaguid cut", valid[:37+17], false, "attested credential data truncated"},
		{"credential id length zero", zeroLen, false, "bad credential id length"},
		{"credential id too long", mkAuthData(testRPID, FlagUP|FlagAT, 0, tooLong, k.cose, nil), false, "bad credential id length"},
		{"credential id longer than data", lenBeyondData, false, "bad credential id length"},
		{"public key missing", mkAuthData(testRPID, FlagUP|FlagAT, 0, id, nil, nil), false, "bad credential public key"},
		{"public key truncated", valid[:len(valid)-1], false, "bad credential public key"},
		{"public key indefinite length", mkAuthData(testRPID, FlagUP|FlagAT, 0, id, []byte{0xbf, 0xff}, nil), false, "bad credential public key"},
		{"extensions flagged but absent", mkAuthData(testRPID, FlagUP|FlagAT|FlagED, 0, id, k.cose, nil), false, "bad extensions"},
		{"extensions truncated", mkAuthData(testRPID, FlagUP|FlagAT|FlagED, 0, id, k.cose, ext[:len(ext)-1]), false, "bad extensions"},
		{"extensions present but not flagged", mkAuthData(testRPID, FlagUP|FlagAT, 0, id, k.cose, ext), false, "trailing bytes"},
		{"trailing byte", append(append([]byte{}, valid...), 0), false, "trailing bytes"},
		{"trailing byte after extensions", mkAuthData(testRPID, FlagUP|FlagAT|FlagED, 0, id, k.cose, append(append([]byte{}, ext...), 0)), false, "trailing bytes"},
		{"attested data present but AT not set", mkAuthData(testRPID, FlagUP, 0, id, k.cose, nil), false, "trailing bytes"},

		{"other rp id", mkAuthData("evil.example", FlagUP|FlagAT, 0, id, k.cose, nil), false, "rpIdHash mismatch"},
		{"rp id is the origin", mkAuthData(testOrigin, FlagUP|FlagAT, 0, id, k.cose, nil), false, "rpIdHash mismatch"},
		{"user not present", mkAuthData(testRPID, FlagAT, 0, id, k.cose, nil), false, "user presence flag not set"},
		{"verified but not present", mkAuthData(testRPID, FlagUV|FlagAT, 0, id, k.cose, nil), true, "user presence flag not set"},
		{"user verification required", valid, true, "user verification required"},
		{"no attested credential data", mkAuthData(testRPID, FlagUP|FlagUV, 0, nil, nil, nil), false, "no attested credential data"},
		{"unsupported credential key", mkAuthData(testRPID, FlagUP|FlagAT, 0, id, cbor.Append(nil, cbor.OrderedMap{{1, 4}, {3, 5}}), nil), false, "unsupported key type 4"},
		{"credential key is not a map", mkAuthData(testRPID, FlagUP|FlagAT, 0, id, cbor.Append(nil, "key"), nil), false, "COSE key is not a map"},
	}
	for _, c := range cases {
		cred, err := testRP.VerifyRegistration(chal, cd, mkAttestation(c.authData), c.requireUV)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		wantErr(t, c.name, err, c.want)
		if cred != nil {
			t.Errorf("%s: credential returned with error", c.name)
		}
	}

	// Flags are reported on the credential.
	cred, err := testRP.VerifyRegistration(chal, cd, mkAttestation(mkAuthData(testRPID, FlagUP|FlagAT, 77, long, k.cose, nil)), false)
	if err != nil {
		t.Fatal(err)
	}
	if cred.UserVerified || cred.BackupEligible || cred.SignCount != 77 || !bytes.Equal(cred.ID, long) || !bytes.Equal(cred.AAGUID, testAAGUID) {
		t.Errorf("credential %+v", cred)
	}
	// Backup state alone does not make a credential backup eligible.
	cred, err = testRP.VerifyRegistration(chal, cd, mkAttestation(mkAuthData(testRPID, FlagUP|FlagBS|FlagAT, 0, id, k.cose, nil)), false)
	if err != nil || cred.BackupEligible {
		t.Errorf("BS without BE: %+v, %v", cred, err)
	}
}

func TestRegistrationResultDoesNotAliasInput(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	att := mkAttestation(mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte("cred-id"), k.cose, nil))
	cred, err := testRP.VerifyRegistration(chal, mkClientData("webauthn.create", chal, testOrigin), att, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range att {
		att[i] = 0xff
	}
	if string(cred.ID) != "cred-id" || !bytes.Equal(cred.AAGUID, testAAGUID) || !bytes.Equal(cred.PublicKey, k.pkix) {
		t.Errorf("credential changed with the request buffer: %+v", cred)
	}
}

func TestRegistrationAttestationObjectChecks(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	cd := mkClientData("webauthn.create", chal, testOrigin)
	ad := mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte("id"), k.cose, nil)
	good := mkAttestation(ad)

	cases := []struct {
		name string
		att  []byte
		want string
	}{
		{"empty", nil, "bad attestationObject"},
		{"truncated", good[:len(good)-1], "bad attestationObject"},
		{"indefinite-length map", []byte{0xbf, 0xff}, "bad attestationObject"},
		{"array", cbor.Append(nil, []any{"none", ad}), "attestationObject is not a map"},
		{"byte string", cbor.Append(nil, ad), "attestationObject is not a map"},
		{"null", cbor.Append(nil, nil), "attestationObject is not a map"},
		{"empty map", cbor.Append(nil, cbor.OrderedMap{}), "missing authData"},
		{"no authData", cbor.Append(nil, cbor.OrderedMap{{"fmt", "none"}, {"attStmt", cbor.OrderedMap{}}}), "missing authData"},
		{"authData as text", cbor.Append(nil, cbor.OrderedMap{{"fmt", "none"}, {"authData", string(ad)}}), "missing authData"},
		{"authData as array", cbor.Append(nil, cbor.OrderedMap{{"authData", []any{ad}}}), "missing authData"},
		{"authData under other name", cbor.Append(nil, cbor.OrderedMap{{"authdata", ad}}), "missing authData"},
	}
	for _, c := range cases {
		cred, err := testRP.VerifyRegistration(chal, cd, c.att, false)
		wantErr(t, c.name, err, c.want)
		if cred != nil {
			t.Errorf("%s: credential returned with error", c.name)
		}
	}
	// "none" attestation: fmt and attStmt are not required to be present.
	if _, err := testRP.VerifyRegistration(chal, cd, cbor.Append(nil, cbor.OrderedMap{{"authData", ad}}), false); err != nil {
		t.Errorf("authData only: %v", err)
	}
}

func TestAssertionAuthenticatorDataChecks(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	cd := mkClientData("webauthn.get", chal, testOrigin)
	ext := cbor.Append(nil, cbor.OrderedMap{{"appid", true}})
	plain := mkAuthData(testRPID, FlagUP, 0, nil, nil, nil)

	cases := []struct {
		name      string
		authData  []byte
		requireUV bool
		want      string
		wantUV    bool
	}{
		{"present only", plain, false, "", false},
		{"present and verified", mkAuthData(testRPID, FlagUP|FlagUV, 0, nil, nil, nil), true, "", true},
		{"verified, not required", mkAuthData(testRPID, FlagUP|FlagUV, 0, nil, nil, nil), false, "", true},
		{"with extensions", mkAuthData(testRPID, FlagUP|FlagED, 0, nil, nil, ext), false, "", false},
		{"with attested credential data", mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte("id"), k.cose, nil), false, "", false},

		{"empty", nil, false, "authenticator data too short", false},
		{"too short", plain[:36], false, "authenticator data too short", false},
		{"trailing byte", append(append([]byte{}, plain...), 0), false, "trailing bytes", false},
		{"extensions flagged but absent", mkAuthData(testRPID, FlagUP|FlagED, 0, nil, nil, nil), false, "bad extensions", false},
		{"AT flagged but absent", mkAuthData(testRPID, FlagUP|FlagAT, 0, nil, nil, nil), false, "attested credential data truncated", false},
		{"other rp id", mkAuthData("evil.example", FlagUP, 0, nil, nil, nil), false, "rpIdHash mismatch", false},
		{"empty rp id", mkAuthData("", FlagUP, 0, nil, nil, nil), false, "rpIdHash mismatch", false},
		{"user not present", mkAuthData(testRPID, 0, 0, nil, nil, nil), false, "user presence flag not set", false},
		{"verified but not present", mkAuthData(testRPID, FlagUV, 0, nil, nil, nil), true, "user presence flag not set", false},
		{"user verification required", plain, true, "user verification required", false},
	}
	cred := &Credential{PublicKey: k.pkix}
	for _, c := range cases {
		// Always correctly signed, so only the check under test can fail.
		res, err := testRP.VerifyAssertion(chal, cred, cd, c.authData, signAssertion(k, c.authData, cd), c.requireUV)
		if c.want == "" {
			if err != nil || res.UserVerified != c.wantUV {
				t.Errorf("%s: %+v, %v", c.name, res, err)
			}
			continue
		}
		wantErr(t, c.name, err, c.want)
		if res != nil {
			t.Errorf("%s: result returned with error", c.name)
		}
	}

	// The rpIdHash error names the configured RP ID.
	ad := mkAuthData("evil.example", FlagUP, 0, nil, nil, nil)
	_, err := testRP.VerifyAssertion(chal, cred, cd, ad, signAssertion(k, ad, cd), false)
	wantErr(t, "rp id hint", err, `"`+testRPID+`"`)
}

// Spec: sign-in / Counter did not increase
// Spec: sign-in / Authenticator without a counter
func TestAssertionSignCounter(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	cd := mkClientData("webauthn.get", chal, testOrigin)
	cases := []struct {
		stored, received uint32
		cloned           bool
	}{
		{0, 0, false}, // authenticator without a counter
		{0, 1, false},
		{5, 6, false},
		{5, 1000, false},
		{0xfffffffe, 0xffffffff, false},
		{5, 5, true},
		{5, 4, true},
		{5, 0, true}, // counter disappeared
		{1, 0, true},
		{0xffffffff, 0, true},
	}
	for _, c := range cases {
		cred := &Credential{PublicKey: k.pkix, SignCount: c.stored}
		ad := mkAuthData(testRPID, FlagUP, c.received, nil, nil, nil)
		res, err := testRP.VerifyAssertion(chal, cred, cd, ad, signAssertion(k, ad, cd), false)
		if c.cloned {
			if !errors.Is(err, ErrCloned) || res != nil {
				t.Errorf("stored %d, received %d: %+v, %v; want ErrCloned", c.stored, c.received, res, err)
			}
			continue
		}
		if err != nil || res.SignCount != c.received {
			t.Errorf("stored %d, received %d: %+v, %v", c.stored, c.received, res, err)
		}
	}
	// A regressed counter with a bad signature is a signature failure, not a
	// clone warning: unauthenticated data must not trigger it.
	cred := &Credential{PublicKey: k.pkix, SignCount: 9}
	ad := mkAuthData(testRPID, FlagUP, 1, nil, nil, nil)
	other := mkAuthData(testRPID, FlagUP, 2, nil, nil, nil)
	_, err := testRP.VerifyAssertion(chal, cred, cd, ad, signAssertion(k, other, cd), false)
	if err == nil || errors.Is(err, ErrCloned) {
		t.Errorf("unsigned counter regression: %v", err)
	}
}

func TestAssertionBadStoredKey(t *testing.T) {
	k := testKeys(t)[0]
	chal := NewChallenge()
	cd := mkClientData("webauthn.get", chal, testOrigin)
	ad := mkAuthData(testRPID, FlagUP, 0, nil, nil, nil)
	sig := signAssertion(k, ad, cd)
	for name, pkix := range map[string][]byte{"empty": nil, "garbage": []byte("not a key"), "COSE instead of PKIX": k.cose, "truncated": k.pkix[:len(k.pkix)-1]} {
		if res, err := testRP.VerifyAssertion(chal, &Credential{PublicKey: pkix}, cd, ad, sig, false); err == nil {
			t.Errorf("%s: accepted: %+v", name, res)
		}
	}
}

// ---- VerifySignature ----

func TestVerifySignature(t *testing.T) {
	data := []byte("authenticator data || client data hash")
	for _, k := range testKeys(t) {
		sig := k.sign(data)
		if err := VerifySignature(k.pkix, data, sig); err != nil {
			t.Errorf("%s: %v", k.name, err)
		}
		wantErr(t, k.name+" other data", VerifySignature(k.pkix, []byte("other data"), sig), "invalid signature")
		wantErr(t, k.name+" empty data", VerifySignature(k.pkix, nil, sig), "invalid signature")
		wantErr(t, k.name+" no signature", VerifySignature(k.pkix, data, nil), "invalid signature")
		wantErr(t, k.name+" garbage signature", VerifySignature(k.pkix, data, []byte("garbage")), "invalid signature")
		for _, o := range testKeys(t) {
			if o.name != k.name {
				wantErr(t, k.name+" key, "+o.name+" signature", VerifySignature(k.pkix, data, o.sign(data)), "invalid signature")
			}
		}
	}

	// ES256 signatures are ASN.1 DER; the raw r||s form is not accepted.
	es := testKeys(t)[0]
	der := es.sign(data)
	if der[0] != 0x30 {
		t.Fatalf("test signature is not DER: %x", der[:4])
	}
	wantErr(t, "raw r||s", VerifySignature(es.pkix, data, bytes.Repeat([]byte{1}, 64)), "invalid signature")
	// RS256 means PKCS#1 v1.5 with SHA-256: PSS and SHA-1 signatures fail.
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPKIX, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	d := sha256.Sum256(data)
	good, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, d[:])
	if err := VerifySignature(rsaPKIX, data, good); err != nil {
		t.Errorf("PKCS#1 v1.5: %v", err)
	}
	pss, _ := rsa.SignPSS(rand.Reader, rk, crypto.SHA256, d[:], nil)
	wantErr(t, "PSS", VerifySignature(rsaPKIX, data, pss), "invalid signature")
	// Signing the data directly instead of its digest fails as well.
	dd := sha256.Sum256(d[:])
	double, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, dd[:])
	wantErr(t, "double hash", VerifySignature(rsaPKIX, data, double), "invalid signature")

	// Not a public key at all.
	for _, bad := range [][]byte{nil, {}, []byte("junk"), es.cose} {
		if err := VerifySignature(bad, data, der); err == nil {
			t.Errorf("key %x accepted", bad)
		}
	}
	// A well-formed PKIX key of a kind WebAuthn signatures do not use.
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xPKIX, err := x509.MarshalPKIXPublicKey(x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, "X25519 key", VerifySignature(xPKIX, data, der), "unsupported key type")
}

// ---- COSE keys ----

func TestParseCOSEKey(t *testing.T) {
	keys := testKeys(t)
	for _, k := range keys {
		pub, alg, err := ParseCOSEKey(k.cose)
		if err != nil || alg != k.alg {
			t.Errorf("%s: alg %d, %v", k.name, alg, err)
			continue
		}
		// The parsed key is the generated key: same PKIX encoding.
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil || !bytes.Equal(der, k.pkix) {
			t.Errorf("%s: parsed key differs from the original (%v)", k.name, err)
		}
	}
	// Extra COSE parameters (e.g. key_ops) and any key order are fine.
	var es map[any]any
	v, _, _ := cbor.Decode(keys[0].cose)
	es = v.(map[any]any)
	x, y := es[int64(-2)].([]byte), es[int64(-3)].([]byte)
	reordered := cbor.Append(nil, cbor.OrderedMap{{-3, y}, {-2, x}, {-1, 1}, {4, []any{2}}, {3, -7}, {1, 2}, {"note", "x"}})
	if _, alg, err := ParseCOSEKey(reordered); err != nil || alg != AlgES256 {
		t.Errorf("reordered key: %d, %v", alg, err)
	}

	v, _, _ = cbor.Decode(keys[1].cose)
	rs := v.(map[any]any)
	n, e := rs[int64(-1)].([]byte), rs[int64(-2)].([]byte)
	v, _, _ = cbor.Decode(keys[2].cose)
	edX := v.(map[any]any)[int64(-2)].([]byte)

	enc := func(m cbor.OrderedMap) []byte { return cbor.Append(nil, m) }
	offCurve := bytes.Repeat([]byte{1}, 32)
	zero := make([]byte, 32)

	cases := []struct {
		name string
		key  []byte
		want string
	}{
		{"empty", nil, "unexpected end of data"},
		{"truncated", keys[0].cose[:len(keys[0].cose)-1], "unexpected end of data"},
		{"array", cbor.Append(nil, []any{1, 2}), "COSE key is not a map"},
		{"integer", cbor.Append(nil, 2), "COSE key is not a map"},
		{"empty map", enc(cbor.OrderedMap{}), "unsupported key type 0"},
		{"kty as text", enc(cbor.OrderedMap{{1, "EC2"}, {3, -7}}), "unsupported key type 0"},
		{"symmetric key", enc(cbor.OrderedMap{{1, 4}, {3, 5}, {-1, zero}}), "unsupported key type 4"},
		{"negative kty", enc(cbor.OrderedMap{{1, -1}}), "unsupported key type -1"},

		{"EC2 without alg", enc(cbor.OrderedMap{{1, 2}, {-1, 1}, {-2, x}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 with RS256 alg", enc(cbor.OrderedMap{{1, 2}, {3, -257}, {-1, 1}, {-2, x}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 ES384", enc(cbor.OrderedMap{{1, 2}, {3, -35}, {-1, 2}, {-2, x}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 P-384 curve id", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 2}, {-2, x}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 without curve", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-2, x}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 short x", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, x[:31]}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 long y", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, x}, {-3, append(append([]byte{}, y...), 0)}}), "unsupported EC2 key"},
		{"EC2 without y", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, x}}), "unsupported EC2 key"},
		{"EC2 compressed y (bool)", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, x}, {-3, true}}), "unsupported EC2 key"},
		{"EC2 x as text", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, string(x)}, {-3, y}}), "unsupported EC2 key"},
		{"EC2 point not on curve", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, offCurve}, {-3, offCurve}}), "invalid P-256 point"},
		{"EC2 zero point", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, zero}, {-3, zero}}), "invalid P-256 point"},
		{"EC2 x and y swapped", enc(cbor.OrderedMap{{1, 2}, {3, -7}, {-1, 1}, {-2, y}, {-3, x}}), "invalid P-256 point"},

		{"RSA without alg", enc(cbor.OrderedMap{{1, 3}, {-1, n}, {-2, e}}), "unsupported RSA key"},
		{"RSA with ES256 alg", enc(cbor.OrderedMap{{1, 3}, {3, -7}, {-1, n}, {-2, e}}), "unsupported RSA key"},
		{"RSA PS256", enc(cbor.OrderedMap{{1, 3}, {3, -37}, {-1, n}, {-2, e}}), "unsupported RSA key"},
		{"RSA 1024 bit", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n[:128]}, {-2, e}}), "unsupported RSA key"},
		{"RSA 2040 bit", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n[:255]}, {-2, e}}), "unsupported RSA key"},
		{"RSA without modulus", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-2, e}}), "unsupported RSA key"},
		{"RSA without exponent", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n}}), "unsupported RSA key"},
		{"RSA empty exponent", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n}, {-2, []byte{}}}), "unsupported RSA key"},
		{"RSA 5 byte exponent", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n}, {-2, []byte{1, 0, 0, 0, 1}}}), "unsupported RSA key"},
		{"RSA exponent as integer", enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, n}, {-2, 65537}}), "unsupported RSA key"},

		{"OKP without alg", enc(cbor.OrderedMap{{1, 1}, {-1, 6}, {-2, edX}}), "unsupported OKP key"},
		{"OKP with ES256 alg", enc(cbor.OrderedMap{{1, 1}, {3, -7}, {-1, 6}, {-2, edX}}), "unsupported OKP key"},
		{"OKP X25519", enc(cbor.OrderedMap{{1, 1}, {3, -8}, {-1, 4}, {-2, edX}}), "unsupported OKP key"},
		{"OKP Ed448", enc(cbor.OrderedMap{{1, 1}, {3, -8}, {-1, 7}, {-2, append(append([]byte{}, edX...), make([]byte, 25)...)}}), "unsupported OKP key"},
		{"OKP short key", enc(cbor.OrderedMap{{1, 1}, {3, -8}, {-1, 6}, {-2, edX[:31]}}), "unsupported OKP key"},
		{"OKP without key", enc(cbor.OrderedMap{{1, 1}, {3, -8}, {-1, 6}}), "unsupported OKP key"},
	}
	for _, c := range cases {
		pub, alg, err := ParseCOSEKey(c.key)
		wantErr(t, c.name, err, c.want)
		if pub != nil || alg != 0 {
			t.Errorf("%s: key %v alg %d returned with error", c.name, pub, alg)
		}
	}

	// A 4-byte exponent and a 4096-bit modulus are within limits.
	big4096, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	pub, alg, err := ParseCOSEKey(enc(cbor.OrderedMap{{1, 3}, {3, -257}, {-1, big4096.N.Bytes()}, {-2, []byte{0, 1, 0, 1}}}))
	if err != nil || alg != AlgRS256 || !big4096.PublicKey.Equal(pub) {
		t.Errorf("4096-bit key: %v, %d, %v", pub, alg, err)
	}
}

// COSE key errors surface through VerifyRegistration, so a credential with an
// unacceptable key is never returned for storage.
func TestRegistrationRejectsWeakRSAKey(t *testing.T) {
	chal := NewChallenge()
	cd := mkClientData("webauthn.create", chal, testOrigin)
	weak := cbor.Append(nil, cbor.OrderedMap{{1, 3}, {3, -257}, {-1, bytes.Repeat([]byte{0xff}, 128)}, {-2, []byte{1, 0, 1}}})
	cred, err := testRP.VerifyRegistration(chal, cd, mkAttestation(mkAuthData(testRPID, FlagUP|FlagAT, 0, []byte("id"), weak, nil)), false)
	wantErr(t, "1024-bit RSA credential", err, "unsupported RSA key")
	if cred != nil {
		t.Error("credential returned with error")
	}
}

// ---- Options and helpers ----

func TestDecodeB64(t *testing.T) {
	raw := []byte{0xfb, 0xff, 0xfe, 0x00, 0x01} // encodes with -/_ (url) or +// (std)
	for _, in := range []string{
		base64.RawURLEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.StdEncoding.EncodeToString(raw),
	} {
		got, err := DecodeB64(in)
		if err != nil || !bytes.Equal(got, raw) {
			t.Errorf("DecodeB64(%q) = %x, %v", in, got, err)
		}
	}
	if !strings.ContainsAny(base64.RawURLEncoding.EncodeToString(raw), "-_") || !strings.ContainsAny(base64.StdEncoding.EncodeToString(raw), "+/") {
		t.Fatal("test input does not exercise both alphabets")
	}
	if got, err := DecodeB64(""); err != nil || len(got) != 0 {
		t.Errorf("empty: %x, %v", got, err)
	}
	if got, err := DecodeB64("aGVsbG8"); err != nil || string(got) != "hello" {
		t.Errorf("hello: %q, %v", got, err)
	}
	for _, bad := range []string{"!!!", "a", "ab cd", "+-/_", "aGVsbG8=x"} {
		if got, err := DecodeB64(bad); err == nil {
			t.Errorf("DecodeB64(%q) = %x, want error", bad, got)
		}
	}
	if B64 != base64.RawURLEncoding {
		t.Error("B64 is not unpadded base64url")
	}
}

func TestNewChallenge(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		c := NewChallenge()
		if len(c) != 32 {
			t.Fatalf("challenge is %d bytes", len(c))
		}
		if seen[string(c)] {
			t.Fatal("challenge repeated")
		}
		seen[string(c)] = true
	}
}

func TestCreationOptions(t *testing.T) {
	chal := []byte{0xfb, 0xff, 1, 2}
	userID := []byte("user-123")
	opts := testRP.CreationOptions(chal, userID, "alice", "Alice A", [][]byte{[]byte("cred-1"), {0xff, 0xfe}})
	// What the browser receives is the JSON form.
	b, err := json.Marshal(opts)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Challenge string `json:"challenge"`
		RP        struct{ ID, Name string }
		User      struct{ ID, Name, DisplayName string }
		Params    []struct {
			Type string
			Alg  int
		} `json:"pubKeyCredParams"`
		Timeout     int
		Attestation string
		Exclude     []map[string]any `json:"excludeCredentials"`
		Selection   struct {
			ResidentKey        string
			RequireResidentKey *bool
			UserVerification   string
		} `json:"authenticatorSelection"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Challenge != "-_8BAg" {
		t.Errorf("challenge %q, want unpadded base64url -_8BAg", got.Challenge)
	}
	if got.RP.ID != testRPID || got.RP.Name != "Test IdP" {
		t.Errorf("rp %+v", got.RP)
	}
	if got.User.ID != "dXNlci0xMjM" || got.User.Name != "alice" || got.User.DisplayName != "Alice A" {
		t.Errorf("user %+v", got.User)
	}
	// Exactly the algorithms the verifier supports, ES256 preferred.
	var algs []int
	for _, p := range got.Params {
		if p.Type != "public-key" {
			t.Errorf("param type %q", p.Type)
		}
		algs = append(algs, p.Alg)
	}
	if !reflect.DeepEqual(algs, []int{-7, -8, -257}) {
		t.Errorf("algorithms %v", algs)
	}
	if got.Attestation != "none" || got.Timeout != 120000 {
		t.Errorf("attestation %q timeout %d", got.Attestation, got.Timeout)
	}
	if got.Selection.ResidentKey != "preferred" || got.Selection.UserVerification != "preferred" ||
		got.Selection.RequireResidentKey == nil || *got.Selection.RequireResidentKey {
		t.Errorf("authenticatorSelection %+v", got.Selection)
	}
	wantEx := []map[string]any{{"type": "public-key", "id": "Y3JlZC0x"}, {"type": "public-key", "id": "__4"}}
	if !reflect.DeepEqual(got.Exclude, wantEx) {
		t.Errorf("excludeCredentials %v", got.Exclude)
	}

	// No credentials to exclude: an empty JSON array, not null.
	b, _ = json.Marshal(testRP.CreationOptions(chal, userID, "alice", "Alice", nil))
	if !strings.Contains(string(b), `"excludeCredentials":[]`) {
		t.Errorf("empty exclude list: %s", b)
	}
}

func TestRequestOptions(t *testing.T) {
	chal := []byte{0xfb, 0xff, 1, 2}
	b, err := json.Marshal(testRP.RequestOptions(chal, [][]byte{[]byte("cred-1"), []byte("cred-2")}, "required"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Challenge        string
		RPID             string `json:"rpId"`
		Timeout          int
		Allow            []CredentialDescriptor `json:"allowCredentials"`
		UserVerification string
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Challenge != "-_8BAg" || got.RPID != testRPID || got.Timeout != 120000 || got.UserVerification != "required" {
		t.Errorf("options %+v", got)
	}
	want := []CredentialDescriptor{{Type: "public-key", ID: "Y3JlZC0x"}, {Type: "public-key", ID: "Y3JlZC0y"}}
	if !reflect.DeepEqual(got.Allow, want) {
		t.Errorf("allowCredentials %+v", got.Allow)
	}
	if strings.Contains(string(b), "transports") {
		t.Errorf("empty transports serialised: %s", b)
	}

	// Username-less login: empty allow list (as [] in JSON) and the default
	// user verification preference.
	opts := testRP.RequestOptions(chal, nil, "")
	if opts["userVerification"] != "preferred" {
		t.Errorf("default userVerification %v", opts["userVerification"])
	}
	b, _ = json.Marshal(opts)
	if !strings.Contains(string(b), `"allowCredentials":[]`) {
		t.Errorf("empty allow list: %s", b)
	}
	if got := testRP.RequestOptions(chal, nil, "discouraged")["userVerification"]; got != "discouraged" {
		t.Errorf("explicit userVerification %v", got)
	}
}

// The browser-facing JSON shapes decode into the response structs.
func TestResponseJSON(t *testing.T) {
	var reg RegistrationResponse
	err := json.Unmarshal([]byte(`{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key","name":"My key",
		"response":{"clientDataJSON":"e30","attestationObject":"oA","transports":["usb","nfc"]}}`), &reg)
	if err != nil {
		t.Fatal(err)
	}
	if reg.ID != "Y3JlZA" || reg.RawID != "Y3JlZA" || reg.Type != "public-key" || reg.Name != "My key" ||
		reg.Response.ClientDataJSON != "e30" || reg.Response.AttestationObject != "oA" ||
		!reflect.DeepEqual(reg.Response.Transports, []string{"usb", "nfc"}) {
		t.Errorf("registration response %+v", reg)
	}
	var as AssertionResponse
	err = json.Unmarshal([]byte(`{"id":"Y3JlZA","rawId":"Y3JlZA","type":"public-key",
		"response":{"clientDataJSON":"e30","authenticatorData":"AAEC","signature":"MEU","userHandle":"dXNlcg"}}`), &as)
	if err != nil {
		t.Fatal(err)
	}
	if as.ID != "Y3JlZA" || as.RawID != "Y3JlZA" || as.Type != "public-key" || as.Response.ClientDataJSON != "e30" ||
		as.Response.AuthenticatorData != "AAEC" || as.Response.Signature != "MEU" || as.Response.UserHandle != "dXNlcg" {
		t.Errorf("assertion response %+v", as)
	}
}
