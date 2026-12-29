// Package jose implements the small subset of JWS/JWT/JWK needed by the IdP:
// compact JWTs signed with RS256, PS256, ES256, RS384, RS512, ES384 or
// EdDSA (Ed25519) and a JWKS document.
// Standard library only.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512" // also SHA-384 and SHA-512 for crypto.Hash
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
	RS384 = "RS384"
	RS512 = "RS512"
	ES384 = "ES384"
	EdDSA = "EdDSA"
)

// algInfo is what an asymmetric algorithm needs: its key type, the curve
// and the size of r and s for ECDSA, its hash (none for EdDSA, which signs
// the message), and whether it is RSA-PSS.
type algInfo struct {
	kty   string // RSA, EC or OKP
	curve elliptic.Curve
	crv   string
	size  int // bytes of r and of s
	hash  crypto.Hash
	pss   bool
}

var algTable = map[string]algInfo{
	RS256: {kty: "RSA", hash: crypto.SHA256},
	PS256: {kty: "RSA", hash: crypto.SHA256, pss: true},
	ES256: {kty: "EC", curve: elliptic.P256(), crv: "P-256", size: 32, hash: crypto.SHA256},
	RS384: {kty: "RSA", hash: crypto.SHA384},
	RS512: {kty: "RSA", hash: crypto.SHA512},
	ES384: {kty: "EC", curve: elliptic.P384(), crv: "P-384", size: 48, hash: crypto.SHA384},
	EdDSA: {kty: "OKP", crv: "Ed25519"},
}

// ecCurves maps the JWK crv of the accepted EC curves to their curve.
var ecCurves = map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384()}

// crvOf names a supported EC curve as a JWK crv.
func crvOf(c elliptic.Curve) string {
	for name, cc := range ecCurves {
		if cc == c {
			return name
		}
	}
	return c.Params().Name
}

// HS256 is HMAC-SHA256. It has no key of its own: a client's HS256 ID
// tokens are keyed with its secret, so it is not in Algs.
const HS256 = "HS256"

// Algs are the algorithms the IdP signs with its own keys, in publishing
// order: the three first algorithms keep their places.
var Algs = []string{RS256, PS256, ES256, RS384, RS512, ES384, EdDSA}

// Signer signs and verifies JWTs with one key: an RSA key for RS256,
// PS256, RS384 or RS512, a P-256 key for ES256, a P-384 key for ES384, or an
// Ed25519 key for EdDSA. Exactly one of Key, EC and Ed is set; an empty Alg
// means RS256.
type Signer struct {
	Key *rsa.PrivateKey
	EC  *ecdsa.PrivateKey
	Ed  ed25519.PrivateKey
	Alg string
	KID string
}

// NewSigner makes an RS256 signer and derives a stable key ID from the
// public key.
func NewSigner(key *rsa.PrivateKey) (*Signer, error) {
	return NewSignerAlg(RS256, key)
}

// NewSignerAlg makes a signer for alg, checking that the key fits it: RSA
// of at least 2048 bits for the RSA algorithms, P-256 for ES256, P-384 for
// ES384, Ed25519 for EdDSA. The key ID is
// the base64url of the first 12 bytes of the SHA-256 of the PKIX public
// key, whatever the algorithm.
func NewSignerAlg(alg string, key crypto.Signer) (*Signer, error) {
	s := &Signer{Alg: alg}
	info, known := algTable[alg]
	if !known {
		return nil, fmt.Errorf("jwt: cannot sign %s", alg)
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if info.kty != "RSA" {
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
		if info.kty != "EC" {
			return nil, fmt.Errorf("an EC key cannot sign %s", alg)
		}
		if k.Curve != info.curve {
			return nil, fmt.Errorf("EC key on curve %s, %s needs %s", k.Curve.Params().Name, alg, info.crv)
		}
		s.EC = k
	case ed25519.PrivateKey:
		if info.kty != "OKP" {
			return nil, fmt.Errorf("an Ed25519 key cannot sign %s", alg)
		}
		if len(k) != ed25519.PrivateKeySize {
			return nil, errors.New("Ed25519 key of the wrong size")
		}
		s.Ed = k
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
	switch {
	case s.EC != nil:
		return &s.EC.PublicKey
	case s.Ed != nil:
		return s.Ed.Public()
	}
	return &s.Key.PublicKey
}

// publicKey is the signer's public key in the form verifySignature takes.
func (s *Signer) publicKey() ClientKey {
	switch {
	case s.EC != nil:
		return ClientKey{EC: &s.EC.PublicKey}
	case s.Ed != nil:
		return ClientKey{Ed: s.Ed.Public().(ed25519.PublicKey)}
	}
	return ClientKey{RSA: &s.Key.PublicKey}
}

// Sign produces a compact JWS. typ is the JOSE "typ" header ("JWT", "at+jwt").
func (s *Signer) Sign(claims map[string]any, typ string) (string, error) {
	return s.signHeader(map[string]any{"alg": s.alg(), "kid": s.KID, "typ": typ}, claims)
}

// signHeader signs claims under header with the signer's key and alg.
func (s *Signer) signHeader(header, claims map[string]any) (string, error) {
	signingInput, err := signingInput(header, claims)
	if err != nil {
		return "", err
	}
	info, known := algTable[s.alg()]
	var sig []byte
	switch {
	case !known:
		err = fmt.Errorf("jwt: cannot sign %s", s.alg())
	case info.kty == "OKP" && s.Ed != nil:
		// RFC 8037: pure Ed25519 over the signing input itself.
		sig = ed25519.Sign(s.Ed, []byte(signingInput))
	case info.kty == "RSA" && s.Key != nil:
		digest := hashOf(info.hash, signingInput)
		if info.pss {
			// RFC 7518 section 3.5: MGF1 with the same hash, salt as long
			// as the hash.
			sig, err = rsa.SignPSS(rand.Reader, s.Key, info.hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, s.Key, info.hash, digest)
		}
	case info.kty == "EC" && s.EC != nil && s.EC.Curve == info.curve:
		// RFC 7518 section 3.4: r and s as big-endian integers of the
		// curve's size, concatenated; never ASN.1.
		var r, ss *big.Int
		if r, ss, err = ecdsa.Sign(rand.Reader, s.EC, hashOf(info.hash, signingInput)); err == nil {
			sig = make([]byte, 2*info.size)
			r.FillBytes(sig[:info.size])
			ss.FillBytes(sig[info.size:])
		}
	default:
		err = fmt.Errorf("jwt: this key cannot sign %s", s.alg())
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

// hashOf hashes the signing input with h.
func hashOf(h crypto.Hash, in string) []byte {
	w := h.New()
	w.Write([]byte(in))
	return w.Sum(nil)
}

// verifySignature checks sig over the signing input in with alg and the
// public key k. fits says whether the key can be used with alg at all (the
// key type, and for ECDSA the curve). It is the one place that verifies
// signatures, for client keys, DPoP proofs and the IdP's own keys.
func verifySignature(alg string, k ClientKey, in string, sig []byte) (fits, ok bool) {
	info, known := algTable[alg]
	switch {
	case !known:
		return false, false
	case info.kty == "RSA" && k.RSA != nil:
		digest := hashOf(info.hash, in)
		if info.pss {
			return true, rsa.VerifyPSS(k.RSA, info.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return true, rsa.VerifyPKCS1v15(k.RSA, info.hash, digest, sig) == nil
	case info.kty == "EC" && k.EC != nil && k.EC.Curve == info.curve:
		if len(sig) != 2*info.size {
			return true, false
		}
		r, s := new(big.Int).SetBytes(sig[:info.size]), new(big.Int).SetBytes(sig[info.size:])
		return true, ecdsa.Verify(k.EC, hashOf(info.hash, in), r, s)
	case info.kty == "OKP" && len(k.Ed) == ed25519.PublicKeySize:
		return true, ed25519.Verify(k.Ed, []byte(in), sig)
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
	if _, ok := verifySignature(h.Alg, s.publicKey(), parts[0]+"."+parts[1], sig); !ok {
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
		raw, _ := s.EC.PublicKey.Bytes() // 0x04 || x || y, of the curve's size each
		n := (len(raw) - 1) / 2
		return map[string]any{
			"kty": "EC",
			"use": "sig",
			"alg": s.alg(),
			"kid": s.KID,
			"crv": crvOf(s.EC.Curve),
			"x":   b64.EncodeToString(raw[1 : 1+n]),
			"y":   b64.EncodeToString(raw[1+n:]),
		}
	}
	if s.Ed != nil {
		return map[string]any{
			"kty": "OKP",
			"use": "sig",
			"alg": s.alg(),
			"kid": s.KID,
			"crv": "Ed25519",
			"x":   b64.EncodeToString(s.Ed.Public().(ed25519.PublicKey)),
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

// HalfHash computes OIDC at_hash and c_hash for an ID token signed with
// alg: the left half of the hash of v with alg's hash. That is SHA-256 for
// RS256, PS256, ES256 and HS256 (and an empty alg), SHA-384 for RS384 and
// ES384, and SHA-512 for RS512 and for EdDSA with Ed25519, which OIDC Core
// leaves open and common implementations hash with SHA-512, the hash
// Ed25519 is built on.
func HalfHash(alg, v string) string {
	h := crypto.SHA256
	if info, ok := algTable[alg]; ok && info.hash != 0 {
		h = info.hash
	} else if alg == EdDSA {
		h = crypto.SHA512
	}
	sum := hashOf(h, v)
	return b64.EncodeToString(sum[:len(sum)/2])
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

// SignHS512 makes an HS512 token with key: the Keycloak profile's refresh
// tokens, which apps may decode but nothing verifies. HS512 is accepted
// nowhere: no verifier here takes it.
func SignHS512(claims map[string]any, typ string, key []byte) (string, error) {
	if len(key) == 0 {
		return "", errors.New("HS512 needs a key")
	}
	in, err := signingInput(map[string]any{"alg": "HS512", "typ": typ}, claims)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha512.New, key)
	mac.Write([]byte(in))
	return in + "." + b64.EncodeToString(mac.Sum(nil)), nil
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
