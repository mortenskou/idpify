// Package webauthn implements the relying-party side of WebAuthn Level 2
// registration and authentication ceremonies ("none" attestation), using only
// the standard library. Supports ES256, RS256 and EdDSA credentials.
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
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/cbor"
)

// COSE algorithm identifiers.
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// Authenticator data flags.
const (
	FlagUP = 0x01 // user present
	FlagUV = 0x04 // user verified
	FlagBE = 0x08 // backup eligible
	FlagBS = 0x10 // backup state
	FlagAT = 0x40 // attested credential data included
	FlagED = 0x80 // extension data included
)

// RP describes this relying party.
type RP struct {
	ID      string   // e.g. "localhost" or "idp.example.test"
	Name    string   // display name
	Origins []string // allowed origins, e.g. "https://idp.example.test:8443"
}

// Credential is a registered public key credential.
type Credential struct {
	ID             []byte
	PublicKey      []byte // PKIX DER
	Alg            int64
	SignCount      uint32
	AAGUID         []byte
	UserVerified   bool
	BackupEligible bool
}

var B64 = base64.RawURLEncoding

// DecodeB64 accepts base64url with or without padding (and std alphabet).
func DecodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// NewChallenge returns 32 random bytes.
func NewChallenge() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// ---- Options sent to the browser ----

type CredentialDescriptor struct {
	Type       string   `json:"type"`
	ID         string   `json:"id"`
	Transports []string `json:"transports,omitempty"`
}

// CreationOptions builds PublicKeyCredentialCreationOptions (binary fields base64url).
func (rp RP) CreationOptions(challenge, userID []byte, userName, displayName string, exclude [][]byte) map[string]any {
	ex := []CredentialDescriptor{}
	for _, id := range exclude {
		ex = append(ex, CredentialDescriptor{Type: "public-key", ID: B64.EncodeToString(id)})
	}
	return map[string]any{
		"challenge": B64.EncodeToString(challenge),
		"rp":        map[string]any{"id": rp.ID, "name": rp.Name},
		"user": map[string]any{
			"id":          B64.EncodeToString(userID),
			"name":        userName,
			"displayName": displayName,
		},
		"pubKeyCredParams": []map[string]any{
			{"type": "public-key", "alg": AlgES256},
			{"type": "public-key", "alg": AlgEdDSA},
			{"type": "public-key", "alg": AlgRS256},
		},
		"timeout":            120000,
		"attestation":        "none",
		"excludeCredentials": ex,
		"authenticatorSelection": map[string]any{
			"residentKey":        "preferred",
			"requireResidentKey": false,
			"userVerification":   "preferred",
		},
	}
}

// RequestOptions builds PublicKeyCredentialRequestOptions. An empty allow list
// asks the browser for a discoverable credential (username-less login).
func (rp RP) RequestOptions(challenge []byte, allow [][]byte, userVerification string) map[string]any {
	al := []CredentialDescriptor{}
	for _, id := range allow {
		al = append(al, CredentialDescriptor{Type: "public-key", ID: B64.EncodeToString(id)})
	}
	if userVerification == "" {
		userVerification = "preferred"
	}
	return map[string]any{
		"challenge":        B64.EncodeToString(challenge),
		"rpId":             rp.ID,
		"timeout":          120000,
		"allowCredentials": al,
		"userVerification": userVerification,
	}
}

// ---- Client data ----

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (rp RP) checkClientData(raw []byte, wantType string, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return fmt.Errorf("webauthn: bad clientDataJSON: %w", err)
	}
	if cd.Type != wantType {
		return fmt.Errorf("webauthn: clientData type %q, want %q", cd.Type, wantType)
	}
	got, err := DecodeB64(cd.Challenge)
	if err != nil || !bytes.Equal(got, challenge) {
		return errors.New("webauthn: challenge mismatch")
	}
	ok := slices.Contains(rp.Origins, cd.Origin)
	if !ok {
		return fmt.Errorf("webauthn: origin %q not allowed (configured: %s)", cd.Origin, strings.Join(rp.Origins, ", "))
	}
	if cd.CrossOrigin {
		return errors.New("webauthn: cross-origin ceremonies are not allowed")
	}
	return nil
}

// ---- Authenticator data ----

type authData struct {
	RPIDHash  []byte
	Flags     byte
	SignCount uint32
	AAGUID    []byte
	CredID    []byte
	COSEKey   []byte
}

func parseAuthData(b []byte) (*authData, error) {
	if len(b) < 37 {
		return nil, errors.New("webauthn: authenticator data too short")
	}
	ad := &authData{RPIDHash: b[:32], Flags: b[32], SignCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.Flags&FlagAT != 0 {
		if len(rest) < 18 {
			return nil, errors.New("webauthn: attested credential data truncated")
		}
		ad.AAGUID = rest[:16]
		l := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if l == 0 || l > 1023 || len(rest) < l {
			return nil, errors.New("webauthn: bad credential id length")
		}
		ad.CredID = rest[:l]
		rest = rest[l:]
		_, n, err := cbor.Decode(rest)
		if err != nil {
			return nil, fmt.Errorf("webauthn: bad credential public key: %w", err)
		}
		ad.COSEKey = rest[:n]
		rest = rest[n:]
	}
	if ad.Flags&FlagED != 0 {
		if _, n, err := cbor.Decode(rest); err != nil {
			return nil, fmt.Errorf("webauthn: bad extensions: %w", err)
		} else {
			rest = rest[n:]
		}
	}
	if len(rest) != 0 {
		return nil, errors.New("webauthn: trailing bytes in authenticator data")
	}
	return ad, nil
}

func (rp RP) checkRPIDHash(h []byte) error {
	want := sha256.Sum256([]byte(rp.ID))
	if !bytes.Equal(h, want[:]) {
		return fmt.Errorf("webauthn: rpIdHash mismatch (is rp_id %q correct for this origin?)", rp.ID)
	}
	return nil
}

// ---- Registration ----

// VerifyRegistration validates an attestation response and returns the new
// credential. Attestation statements are not verified (we request "none").
func (rp RP) VerifyRegistration(challenge, clientDataJSON, attestationObject []byte, requireUV bool) (*Credential, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.create", challenge); err != nil {
		return nil, err
	}
	obj, _, err := cbor.Decode(attestationObject)
	if err != nil {
		return nil, fmt.Errorf("webauthn: bad attestationObject: %w", err)
	}
	m, ok := obj.(map[any]any)
	if !ok {
		return nil, errors.New("webauthn: attestationObject is not a map")
	}
	raw, ok := m["authData"].([]byte)
	if !ok {
		return nil, errors.New("webauthn: attestationObject missing authData")
	}
	ad, err := parseAuthData(raw)
	if err != nil {
		return nil, err
	}
	if err := rp.checkRPIDHash(ad.RPIDHash); err != nil {
		return nil, err
	}
	if ad.Flags&FlagUP == 0 {
		return nil, errors.New("webauthn: user presence flag not set")
	}
	if requireUV && ad.Flags&FlagUV == 0 {
		return nil, errors.New("webauthn: user verification required")
	}
	if ad.Flags&FlagAT == 0 {
		return nil, errors.New("webauthn: no attested credential data")
	}
	pub, alg, err := ParseCOSEKey(ad.COSEKey)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Credential{
		ID:             append([]byte(nil), ad.CredID...),
		PublicKey:      der,
		Alg:            alg,
		SignCount:      ad.SignCount,
		AAGUID:         append([]byte(nil), ad.AAGUID...),
		UserVerified:   ad.Flags&FlagUV != 0,
		BackupEligible: ad.Flags&FlagBE != 0,
	}, nil
}

// ParseCOSEKey converts a COSE_Key into a Go public key.
func ParseCOSEKey(b []byte) (crypto.PublicKey, int64, error) {
	v, _, err := cbor.Decode(b)
	if err != nil {
		return nil, 0, err
	}
	m, ok := v.(map[any]any)
	if !ok {
		return nil, 0, errors.New("webauthn: COSE key is not a map")
	}
	kty, _ := m[int64(1)].(int64)
	alg, _ := m[int64(3)].(int64)
	switch kty {
	case 2: // EC2
		crv, _ := m[int64(-1)].(int64)
		x, _ := m[int64(-2)].([]byte)
		y, _ := m[int64(-3)].([]byte)
		if alg != AlgES256 || crv != 1 || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("webauthn: unsupported EC2 key (need ES256/P-256)")
		}
		raw := append(append([]byte{0x04}, x...), y...)
		if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
			return nil, 0, errors.New("webauthn: invalid P-256 point")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, alg, nil
	case 3: // RSA
		n, _ := m[int64(-1)].([]byte)
		e, _ := m[int64(-2)].([]byte)
		if alg != AlgRS256 || len(n) < 256 || len(e) == 0 || len(e) > 4 {
			return nil, 0, errors.New("webauthn: unsupported RSA key (need RS256, >=2048 bit)")
		}
		ei := int(new(big.Int).SetBytes(e).Int64())
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ei}, alg, nil
	case 1: // OKP
		crv, _ := m[int64(-1)].(int64)
		x, _ := m[int64(-2)].([]byte)
		if alg != AlgEdDSA || crv != 6 || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("webauthn: unsupported OKP key (need Ed25519)")
		}
		return ed25519.PublicKey(x), alg, nil
	}
	return nil, 0, fmt.Errorf("webauthn: unsupported key type %d", kty)
}

// ---- Authentication ----

// AssertionResult is returned after a successful assertion.
type AssertionResult struct {
	SignCount    uint32
	UserVerified bool
}

// ErrCloned indicates a sign counter regression (possible cloned authenticator).
var ErrCloned = errors.New("webauthn: signature counter did not increase (possible cloned authenticator)")

// VerifyAssertion checks an authentication response against a stored credential.
func (rp RP) VerifyAssertion(challenge []byte, cred *Credential, clientDataJSON, authenticatorData, signature []byte, requireUV bool) (*AssertionResult, error) {
	if err := rp.checkClientData(clientDataJSON, "webauthn.get", challenge); err != nil {
		return nil, err
	}
	ad, err := parseAuthData(authenticatorData)
	if err != nil {
		return nil, err
	}
	if err := rp.checkRPIDHash(ad.RPIDHash); err != nil {
		return nil, err
	}
	if ad.Flags&FlagUP == 0 {
		return nil, errors.New("webauthn: user presence flag not set")
	}
	if requireUV && ad.Flags&FlagUV == 0 {
		return nil, errors.New("webauthn: user verification required")
	}
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authenticatorData...), cdHash[:]...)
	if err := VerifySignature(cred.PublicKey, signed, signature); err != nil {
		return nil, err
	}
	if (ad.SignCount != 0 || cred.SignCount != 0) && ad.SignCount <= cred.SignCount {
		return nil, ErrCloned
	}
	return &AssertionResult{SignCount: ad.SignCount, UserVerified: ad.Flags&FlagUV != 0}, nil
}

// VerifySignature verifies sig over data with a PKIX DER public key.
func VerifySignature(pkix, data, sig []byte) error {
	pub, err := x509.ParsePKIXPublicKey(pkix)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return errors.New("webauthn: invalid signature")
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("webauthn: invalid signature")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(k, data, sig) {
			return errors.New("webauthn: invalid signature")
		}
	default:
		return fmt.Errorf("webauthn: unsupported key type %T", pub)
	}
	return nil
}

// ParseUserHandle-free helpers for decoding browser JSON.

// RegistrationResponse is the JSON the browser posts after navigator.credentials.create.
type RegistrationResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports"`
	} `json:"response"`
	Name string `json:"name"`
}

// AssertionResponse is the JSON the browser posts after navigator.credentials.get.
type AssertionResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}
