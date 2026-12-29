// Package jose implements the small subset of JWS/JWT/JWK needed by the IdP:
// compact JWTs signed with RS256, PS256 or ES256 and a JWKS document.
// Standard library only.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

// Signing algorithms, in the order keys are published.
const (
	RS256 = "RS256"
	PS256 = "PS256"
	ES256 = "ES256"
)

// HS256 is HMAC-SHA256. It has no key of its own: a client's HS256 ID
// tokens are keyed with its secret, so it is not in Algs.
const HS256 = "HS256"

// Algs are the algorithms the IdP signs with its own keys, in publishing
// order.
var Algs = []string{RS256, PS256, ES256}

// Signer signs and verifies JWTs with one key: an RSA key for RS256 or
// PS256, or a P-256 key for ES256. Exactly one of Key and EC is set; an
// empty Alg means RS256.
type Signer struct {
	Key *rsa.PrivateKey
	EC  *ecdsa.PrivateKey
	Alg string
	KID string
}

// NewSigner makes an RS256 signer and derives a stable key ID from the
// public key.
func NewSigner(key *rsa.PrivateKey) (*Signer, error) {
	return NewSignerAlg(RS256, key)
}

// NewSignerAlg makes a signer for alg, checking that the key fits it: RSA
// of at least 2048 bits for RS256 and PS256, P-256 for ES256. The key ID is
// the base64url of the first 12 bytes of the SHA-256 of the PKIX public
// key, whatever the algorithm.
func NewSignerAlg(alg string, key crypto.Signer) (*Signer, error) {
	s := &Signer{Alg: alg}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if alg != RS256 && alg != PS256 {
			return nil, fmt.Errorf("an RSA key cannot sign %s", alg)
		}
		if k.N == nil {
			return nil, errors.New("RSA key without a modulus")
		}
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key has %d bits, at least 2048 are needed", k.N.BitLen())
		}
		s.Key = k
	case *ecdsa.PrivateKey:
		if alg != ES256 {
			return nil, fmt.Errorf("an EC key cannot sign %s", alg)
		}
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("EC key on curve %s, ES256 needs P-256", k.Curve.Params().Name)
		}
		s.EC = k
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	s.KID = b64.EncodeToString(sum[:12])
	return s, nil
}

// alg returns the signer's algorithm, RS256 when unset.
func (s *Signer) alg() string {
	if s.Alg == "" {
		return RS256
	}
	return s.Alg
}

// Algorithm returns the signer's algorithm.
func (s *Signer) Algorithm() string { return s.alg() }

// Public returns the public key.
func (s *Signer) Public() crypto.PublicKey {
	if s.EC != nil {
		return &s.EC.PublicKey
	}
	return &s.Key.PublicKey
}

// Sign produces a compact JWS. typ is the JOSE "typ" header ("JWT", "at+jwt").
func (s *Signer) Sign(claims map[string]any, typ string) (string, error) {
	signingInput, err := signingInput(map[string]any{"alg": s.alg(), "kid": s.KID, "typ": typ}, claims)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(signingInput))
	var sig []byte
	switch s.alg() {
	case RS256:
		sig, err = rsa.SignPKCS1v15(rand.Reader, s.Key, crypto.SHA256, digest[:])
	case PS256:
		// RFC 7518 section 3.5: MGF1 with SHA-256, salt as long as the hash.
		sig, err = rsa.SignPSS(rand.Reader, s.Key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	case ES256:
		// RFC 7518 section 3.4: r and s as 32-byte big-endian integers,
		// concatenated; never ASN.1.
		var r, ss *big.Int
		if r, ss, err = ecdsa.Sign(rand.Reader, s.EC, digest[:]); err == nil {
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			ss.FillBytes(sig[32:])
		}
	default:
		err = fmt.Errorf("jwt: cannot sign %s", s.alg())
	}
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

// signingInput is the base64url header and claims joined by a dot.
func signingInput(header, claims map[string]any) (string, error) {
	hb, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(hb) + "." + b64.EncodeToString(cb), nil
}

// verifySignature checks sig over digest (a SHA-256 hash) with alg and the
// public key. fits says whether the key can be used with alg at all. It is
// the one place that verifies RS256, PS256 and ES256, for client keys and
// the IdP's own.
func verifySignature(alg string, rsaPub *rsa.PublicKey, ecPub *ecdsa.PublicKey, digest, sig []byte) (fits, ok bool) {
	switch {
	case alg == RS256 && rsaPub != nil:
		return true, rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest, sig) == nil
	case alg == PS256 && rsaPub != nil:
		return true, rsa.VerifyPSS(rsaPub, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	case alg == ES256 && ecPub != nil:
		if len(sig) != 64 {
			return true, false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return true, ecdsa.Verify(ecPub, digest, r, s)
	}
	return false, false
}

// Header is the decoded JOSE header.
type Header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

var (
	ErrMalformed = errors.New("jwt: malformed token")
	ErrSignature = errors.New("jwt: invalid signature")
	ErrExpired   = errors.New("jwt: token expired")
)

// Verify checks the signature and returns header and claims. It does not
// validate time-based claims; use CheckTimes for that.
func (s *Signer) Verify(token string) (Header, map[string]any, error) {
	var h Header
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return h, nil, ErrMalformed
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return h, nil, ErrMalformed
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return h, nil, ErrMalformed
	}
	if h.Alg != s.alg() {
		return h, nil, fmt.Errorf("jwt: unsupported alg %q for this %s key", h.Alg, s.alg())
	}
	if h.Kid != "" && h.Kid != s.KID {
		return h, nil, fmt.Errorf("jwt: unknown kid %q", h.Kid)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return h, nil, ErrMalformed
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	var rsaPub *rsa.PublicKey
	var ecPub *ecdsa.PublicKey
	if s.EC != nil {
		ecPub = &s.EC.PublicKey
	} else {
		rsaPub = &s.Key.PublicKey
	}
	if _, ok := verifySignature(h.Alg, rsaPub, ecPub, digest[:], sig); !ok {
		return h, nil, ErrSignature
	}
	cb, err := b64.DecodeString(parts[1])
	if err != nil {
		return h, nil, ErrMalformed
	}
	claims := map[string]any{}
	dec := json.NewDecoder(strings.NewReader(string(cb)))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil {
		return h, nil, ErrMalformed
	}
	return h, claims, nil
}

// CheckTimes validates exp (and nbf when present) with the given leeway.
func CheckTimes(claims map[string]any, now time.Time, leeway time.Duration) error {
	exp, ok := NumericClaim(claims, "exp")
	if !ok {
		return ErrMalformed
	}
	if now.Add(-leeway).Unix() >= exp {
		return ErrExpired
	}
	if nbf, ok := NumericClaim(claims, "nbf"); ok && now.Add(leeway).Unix() < nbf {
		return errors.New("jwt: token not yet valid")
	}
	return nil
}

// NumericClaim reads a NumericDate claim decoded with UseNumber or as float64.
func NumericClaim(claims map[string]any, name string) (int64, bool) {
	switch v := claims[name].(type) {
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			f, ferr := v.Float64()
			if ferr != nil {
				return 0, false
			}
			return int64(f), true
		}
		return i, true
	case float64:
		return int64(v), true
	case int64:
		return v, true
	case int:
		return int64(v), true
	}
	return 0, false
}

// JWK returns the public key as a JWK map, marked with the signer's alg.
func (s *Signer) JWK() map[string]any {
	if s.EC != nil {
		raw, _ := s.EC.PublicKey.Bytes() // 0x04 || x || y, 32 bytes each
		return map[string]any{
			"kty": "EC",
			"use": "sig",
			"alg": s.alg(),
			"kid": s.KID,
			"crv": "P-256",
			"x":   b64.EncodeToString(raw[1:33]),
			"y":   b64.EncodeToString(raw[33:65]),
		}
	}
	pub := s.Key.PublicKey
	return map[string]any{
		"kty": "RSA",
		"use": "sig",
		"alg": s.alg(),
		"kid": s.KID,
		"n":   b64.EncodeToString(pub.N.Bytes()),
		"e":   b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// JWKS returns the key set document served at the jwks_uri.
func (s *Signer) JWKS() map[string]any {
	return map[string]any{"keys": []any{s.JWK()}}
}

// Tamper flips a bit in the signature, producing a well-formed token with an
// invalid signature. Used for fault injection.
func Tamper(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return token
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return token
	}
	sig[len(sig)/2] ^= 0x01
	return parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig)
}

// HalfHash computes OIDC at_hash/c_hash for RS256 (left half of SHA-256).
func HalfHash(v string) string {
	sum := sha256.Sum256([]byte(v))
	return b64.EncodeToString(sum[:16])
}

// SignNone makes an unsigned token: header {"alg":"none","typ":typ}, no
// kid, and an empty third part. It exists only for the alg_none fault;
// nothing in this package accepts such a token.
func SignNone(claims map[string]any, typ string) (string, error) {
	in, err := signingInput(map[string]any{"alg": "none", "typ": typ}, claims)
	if err != nil {
		return "", err
	}
	return in + ".", nil
}

// SignHMAC makes an HS256 token keyed with key under kid. It exists only
// for the alg_hs256 fault, whose key is the PEM of the published RSA public
// key (the key-confusion attack); KeySet never accepts HMAC.
func SignHMAC(claims map[string]any, typ, kid string, key []byte) (string, error) {
	return signHS256(map[string]any{"alg": HS256, "kid": kid, "typ": typ}, claims, key)
}

// SignSecret makes an HS256 token keyed with a client's secret: the ID and
// logout tokens of a client set to HS256, and the alg_hs256_secret fault.
// It has no kid unless one is given (the unknown_kid fault).
func SignSecret(claims map[string]any, typ, kid string, secret []byte) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("HS256 needs the client's secret, and the client has none")
	}
	h := map[string]any{"alg": HS256, "typ": typ}
	if kid != "" {
		h["kid"] = kid
	}
	return signHS256(h, claims, secret)
}

func signHS256(header, claims map[string]any, key []byte) (string, error) {
	in, err := signingInput(header, claims)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(in))
	return in + "." + b64.EncodeToString(mac.Sum(nil)), nil
}
