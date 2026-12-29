package jose

// Verification of JWTs that clients sign with their own keys: assertions for
// private_key_jwt client authentication (RFC 7523) and request objects (RFC
// 9101). The keys come only from the client's registered JWK set, never from
// the token; the algorithm must fit the key; none, HMAC, crit and keys or
// key URLs in the header are refused. Separate from Signer, which signs
// with the IdP's own key.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// ClientAlgs are the signature algorithms accepted from clients, in the
// order discovery lists them.
var ClientAlgs = []string{RS256, PS256, ES256, RS384, RS512, ES384, EdDSA}

// clientAlgList is ClientAlgs for error messages.
var clientAlgList = "RS256, PS256, ES256, RS384, RS512, ES384 or EdDSA"

// ClientKey is one public key of a client.
type ClientKey struct {
	KID, Use, Alg string
	// X5C is the key's certificate chain as the JWK gives it (base64
	// DER); its first certificate holds this key.
	X5C []string
	RSA *rsa.PublicKey
	EC  *ecdsa.PublicKey
	Ed  ed25519.PublicKey
}

// ClientKeys is a client's public key set.
type ClientKeys struct{ keys []ClientKey }

// EncryptionKey returns the client's first RSA key with use enc, which
// tokens are encrypted to; ok is false without one. Such a key never
// verifies a signature.
func (ks ClientKeys) EncryptionKey() (kid string, key *rsa.PublicKey, ok bool) {
	for _, k := range ks.keys {
		if k.Use == "enc" && k.RSA != nil {
			return k.KID, k.RSA, true
		}
	}
	return "", nil, false
}

// Len returns the number of keys.
func (ks ClientKeys) Len() int { return len(ks.keys) }

var b64s = b64.Strict()

// privateMembers are JWK members that hold private or symmetric key material.
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// ParseClientKeys reads a JWK set ({"keys": [...]}) of public keys: RSA of
// at least 2048 bits, EC P-256 or P-384, or OKP Ed25519, without private
// parts, use absent or sig (or enc for an RSA key, which only ever
// encrypts to the client: see EncryptionKey), alg absent or one that fits
// the key, and distinct kids when there are several keys. Errors name the
// key (counted from 1) and the rule.
func ParseClientKeys(raw []byte) (ClientKeys, error) {
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ClientKeys{}, fmt.Errorf("the key set is not a JSON object with a keys array: %v", err)
	}
	if len(doc.Keys) == 0 {
		return ClientKeys{}, errors.New("the key set needs at least one key in keys")
	}
	var ks ClientKeys
	kids := map[string]bool{}
	for i, m := range doc.Keys {
		k, err := parseClientKey(m, true)
		if err != nil {
			return ClientKeys{}, fmt.Errorf("key %d: %v", i+1, err)
		}
		if len(doc.Keys) > 1 {
			if k.KID == "" {
				return ClientKeys{}, fmt.Errorf("key %d: a set with several keys needs a kid on each", i+1)
			}
			if kids[k.KID] {
				return ClientKeys{}, fmt.Errorf("key %d: kid %q is used twice", i+1, k.KID)
			}
			kids[k.KID] = true
		}
		ks.keys = append(ks.keys, k)
	}
	return ks, nil
}

// MaxRSABits is the largest RSA modulus a client key or DPoP proof key may
// have. A key comes from the request, and verifying with a modulus of
// millions of bits costs far more than the request's size. 8192 is the
// limit Go's crypto/tls puts on peers' RSA keys (CVE-2023-29409), and above
// the 4096 bits that clients and providers use in practice.
const MaxRSABits = 8192

// parseClientKey reads one public key; allowEnc admits an RSA key with use
// enc (a client's key set, never a DPoP proof's jwk).
func parseClientKey(m map[string]json.RawMessage, allowEnc bool) (k ClientKey, err error) {
	for _, p := range privateMembers {
		if _, ok := m[p]; ok {
			return k, fmt.Errorf("private key part %s; paste only the public key", p)
		}
	}
	str := func(name string) (string, error) {
		v, ok := m[name]
		if !ok {
			return "", nil
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return "", fmt.Errorf("%s must be a string", name)
		}
		return s, nil
	}
	bin := func(name string) ([]byte, error) {
		s, err := str(name)
		if err != nil {
			return nil, err
		}
		b, err := b64s.DecodeString(s)
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("%s must be base64url without padding", name)
		}
		return b, nil
	}
	kty, err := str("kty")
	if err != nil {
		return k, err
	}
	if k.KID, err = str("kid"); err != nil {
		return k, err
	}
	if k.Use, err = str("use"); err != nil {
		return k, err
	}
	encKey := k.Use == "enc" && allowEnc && kty == "RSA"
	if k.Use != "" && k.Use != "sig" && !encKey {
		if allowEnc && k.Use == "enc" {
			return k, fmt.Errorf("use enc on a %s key; only RSA keys can be encryption keys (use enc)", kty)
		}
		return k, fmt.Errorf("use %q; only signing keys (use sig) are accepted", k.Use)
	}
	if k.Alg, err = str("alg"); err != nil {
		return k, err
	}
	if encKey {
		if k.Alg != "" && !slices.Contains(JWEAlgs, k.Alg) {
			return k, fmt.Errorf("alg %q does not fit an encryption key; use %s, or leave alg out", k.Alg, strings.Join(JWEAlgs, " or "))
		}
		alg := k.Alg
		k.Alg = "" // the RSA checks below are about signature algorithms
		defer func() { k.Alg = alg }()
	}
	switch kty {
	case "RSA":
		if k.Alg != "" && (algTable[k.Alg].kty != "RSA") {
			return k, fmt.Errorf("alg %q does not fit an RSA key; use RS256, PS256, RS384 or RS512, or leave alg out", k.Alg)
		}
		n, err := bin("n")
		if err != nil {
			return k, err
		}
		e, err := bin("e")
		if err != nil {
			return k, err
		}
		N := new(big.Int).SetBytes(n)
		if N.BitLen() < 2048 {
			return k, fmt.Errorf("RSA key of %d bits; it needs at least 2048 bits", N.BitLen())
		}
		if N.BitLen() > MaxRSABits {
			return k, fmt.Errorf("RSA key of %d bits; it may have at most %d bits", N.BitLen(), MaxRSABits)
		}
		E := new(big.Int).SetBytes(e)
		if len(e) > 4 || E.Bit(0) == 0 || E.Cmp(big.NewInt(1)) <= 0 || E.Cmp(big.NewInt(1<<31-1)) > 0 {
			return k, errors.New("RSA exponent e must be odd, greater than 1 and fit in 31 bits")
		}
		k.RSA = &rsa.PublicKey{N: N, E: int(E.Int64())}
	case "EC":
		crv, err := str("crv")
		if err != nil {
			return k, err
		}
		curve, ok := ecCurves[crv]
		if !ok {
			return k, fmt.Errorf("curve %q; only P-256 and P-384 are supported", crv)
		}
		want := ES256
		if crv == "P-384" {
			want = ES384
		}
		if k.Alg != "" && k.Alg != want {
			return k, fmt.Errorf("alg %q does not fit a %s key; use %s, or leave alg out", k.Alg, crv, want)
		}
		x, err := bin("x")
		if err != nil {
			return k, err
		}
		y, err := bin("y")
		if err != nil {
			return k, err
		}
		size := algTable[want].size
		if len(x) != size || len(y) != size {
			return k, fmt.Errorf("%s coordinates x and y must be %d bytes each", crv, size)
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
		if err != nil {
			return k, fmt.Errorf("the point x, y is not on the %s curve", crv)
		}
		k.EC = pub
	case "OKP":
		crv, err := str("crv")
		if err != nil {
			return k, err
		}
		if crv != "Ed25519" {
			return k, fmt.Errorf("OKP curve %q; only Ed25519 is supported", crv)
		}
		if k.Alg != "" && k.Alg != EdDSA {
			return k, fmt.Errorf("alg %q does not fit an Ed25519 key; use EdDSA, or leave alg out", k.Alg)
		}
		x, err := bin("x")
		if err != nil {
			return k, err
		}
		if len(x) != ed25519.PublicKeySize {
			return k, fmt.Errorf("Ed25519 x must be %d bytes", ed25519.PublicKeySize)
		}
		k.Ed = ed25519.PublicKey(x)
	case "":
		return k, errors.New("kty is missing; use RSA, EC or OKP")
	default:
		return k, fmt.Errorf("kty %q; only RSA, EC and OKP keys are supported", kty)
	}
	if raw, ok := m["x5c"]; ok {
		if k.X5C, err = parseX5C(raw, k); err != nil {
			return k, err
		}
	}
	return k, nil
}

// parseX5C reads a JWK's x5c (RFC 7517 section 4.7): standard base64 DER
// certificates, the first holding the JWK's own key.
func parseX5C(raw json.RawMessage, k ClientKey) ([]string, error) {
	var certs []string
	if err := json.Unmarshal(raw, &certs); err != nil || len(certs) == 0 {
		return nil, errors.New("x5c must be a non-empty array of base64 DER certificates")
	}
	for i, c := range certs {
		if _, err := base64.StdEncoding.DecodeString(c); err != nil || c == "" {
			return nil, fmt.Errorf("x5c[%d] is not standard base64", i)
		}
	}
	der, _ := base64.StdEncoding.DecodeString(certs[0])
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("x5c[0] is not a DER certificate")
	}
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	var own crypto.PublicKey
	switch {
	case k.RSA != nil:
		own = k.RSA
	case k.EC != nil:
		own = k.EC
	default:
		own = k.Ed
	}
	if !ok || !pub.Equal(own) {
		return nil, errors.New("x5c[0] holds another key than the JWK itself")
	}
	return certs, nil
}

// HasCertificate reports whether der is byte for byte the first x5c
// certificate of one of the keys (self_signed_tls_client_auth, RFC 8705
// section 2.2).
func (ks ClientKeys) HasCertificate(der []byte) bool {
	if len(der) == 0 {
		return false
	}
	for _, k := range ks.keys {
		if len(k.X5C) > 0 {
			if c, err := base64.StdEncoding.DecodeString(k.X5C[0]); err == nil && bytes.Equal(c, der) {
				return true
			}
		}
	}
	return false
}

// JSON returns the set with only the public members of each key, the form
// kept in the store.
func (ks ClientKeys) JSON() []byte {
	keys := make([]map[string]any, 0, len(ks.keys))
	for _, k := range ks.keys {
		m := map[string]any{}
		switch {
		case k.RSA != nil:
			m["kty"], m["n"], m["e"] = "RSA", b64.EncodeToString(k.RSA.N.Bytes()), b64.EncodeToString(big.NewInt(int64(k.RSA.E)).Bytes())
		case k.Ed != nil:
			m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64.EncodeToString(k.Ed)
		default:
			raw, _ := k.EC.Bytes()
			n := (len(raw) - 1) / 2
			m["kty"], m["crv"], m["x"], m["y"] = "EC", crvOf(k.EC.Curve), b64.EncodeToString(raw[1:1+n]), b64.EncodeToString(raw[1+n:])
		}
		for name, v := range map[string]string{"kid": k.KID, "use": k.Use, "alg": k.Alg} {
			if v != "" {
				m[name] = v
			}
		}
		if len(k.X5C) > 0 {
			m["x5c"] = k.X5C
		}
		keys = append(keys, m)
	}
	out, _ := json.Marshal(map[string]any{"keys": keys})
	return out
}

// refusedHeaders are header members that are never accepted from a client:
// crit (no extensions are understood), and keys or key URLs, since keys
// come only from the client's registered set.
var refusedHeaders = []string{"crit", "jwk", "jku", "x5c", "x5u"}

// clientJWTHeader splits a compact JWS from a client and checks the rules
// every client JWT keeps, whatever signs it: three parts, a JSON object
// header without crit or keys, and string alg, kid and typ. hm holds the
// header's members, to tell an absent kid from an empty one.
func clientJWTHeader(token string) (parts []string, h Header, hm map[string]json.RawMessage, err error) {
	parts = strings.Split(token, ".")
	if len(parts) == 5 {
		return nil, h, nil, errors.New("encrypted JWTs (JWE) are not supported; sign the JWT instead")
	}
	if len(parts) != 3 {
		return nil, h, nil, errors.New("not a signed JWT: it must have three dot-separated parts")
	}
	hb, err := b64s.DecodeString(parts[0])
	if err != nil {
		return nil, h, nil, errors.New("the JWT header is not base64url")
	}
	if err := json.Unmarshal(hb, &hm); err != nil || hm == nil {
		return nil, h, nil, errors.New("the JWT header is not a JSON object")
	}
	for _, name := range refusedHeaders {
		if _, ok := hm[name]; ok {
			return nil, h, nil, fmt.Errorf("the JWT header member %s is not accepted; keys come only from the client's registration", name)
		}
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, h, nil, errors.New("the JWT header members alg, kid and typ must be strings")
	}
	return parts, h, hm, nil
}

// clientJWTClaims decodes a verified client JWT's payload.
func clientJWTClaims(payload string) (map[string]any, error) {
	cb, err := b64s.DecodeString(payload)
	if err != nil {
		return nil, errors.New("the JWT payload is not base64url")
	}
	claims := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(cb))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return nil, errors.New("the JWT payload is not a JSON object")
	}
	return claims, nil
}

// ErrNoClientKey is matched (errors.Is) by VerifyClientJWT's errors about
// the keys: a kid that names no key, no key fitting alg, or a signature that
// verifies with none. A fresher copy of the client's keys may fix them.
var ErrNoClientKey = errors.New("no key of the client verifies the JWT")

// keyError is an error about the client's keys: its own message, matching
// ErrNoClientKey.
type keyError string

func (e keyError) Error() string        { return string(e) }
func (e keyError) Is(target error) bool { return target == ErrNoClientKey }

// VerifyClientJWT checks a compact JWS signed by a client with one of its
// keys and returns header and claims. It does not check any claim.
func VerifyClientJWT(token string, ks ClientKeys) (Header, map[string]any, error) {
	parts, h, hm, err := clientJWTHeader(token)
	if err != nil {
		return h, nil, err
	}
	switch {
	case h.Alg == "none":
		return h, nil, errors.New("unsigned JWTs (alg none) are not accepted")
	case strings.HasPrefix(h.Alg, "HS"):
		return h, nil, fmt.Errorf("alg %s (HMAC) is not accepted; sign with %s", h.Alg, clientAlgList)
	case !slices.Contains(ClientAlgs, h.Alg):
		return h, nil, fmt.Errorf("alg %q is not supported; use %s", h.Alg, clientAlgList)
	}
	sig, err := b64s.DecodeString(parts[2])
	if err != nil {
		return h, nil, errors.New("the JWT signature is not base64url")
	}
	var candidates []ClientKey
	if _, named := hm["kid"]; named {
		for _, k := range ks.keys {
			if k.KID == h.Kid && k.Use != "enc" {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) == 0 {
			return h, nil, keyError(fmt.Sprintf("kid %q names no key of the client", h.Kid))
		}
	} else {
		for _, k := range ks.keys {
			if k.Use != "enc" {
				candidates = append(candidates, k)
			}
		}
	}
	in := parts[0] + "." + parts[1]
	fits, ok := false, false
	for _, k := range candidates {
		if k.Alg != "" && k.Alg != h.Alg {
			continue
		}
		var f bool
		if f, ok = verifySignature(h.Alg, k, in, sig); f {
			fits = true
		}
		if ok {
			break
		}
	}
	if !fits {
		return h, nil, keyError(fmt.Sprintf("no key of the client fits alg %s", h.Alg))
	}
	if !ok {
		return h, nil, keyError("the JWT signature does not verify with the client's keys")
	}
	claims, err := clientJWTClaims(parts[1])
	if err != nil {
		return h, nil, err
	}
	return h, claims, nil
}

// VerifySecretJWT checks a client_secret_jwt assertion: a compact JWS with
// alg HS256 whose MAC is keyed with the client's secret, under the same
// header rules as VerifyClientJWT. A kid is allowed and ignored (there is
// one secret). It does not check any claim.
func VerifySecretJWT(token string, secret []byte) (Header, map[string]any, error) {
	return verifySecret(token, secret, "for client_secret_jwt; sign with HS256 keyed with the client secret")
}

// VerifySecret checks an HS256 token keyed with a client's secret, under
// the header rules of VerifySecretJWT: IdPify's own HS256 ID tokens when
// they come back as hints. The caller decides that the token may be HS256
// at all, from the client's configuration and never from the header. It
// does not check any claim.
func VerifySecret(token string, secret []byte) (Header, map[string]any, error) {
	return verifySecret(token, secret, "here; only HS256 keyed with the client secret")
}

func verifySecret(token string, secret []byte, which string) (Header, map[string]any, error) {
	parts, h, _, err := clientJWTHeader(token)
	if err != nil {
		return h, nil, err
	}
	switch {
	case h.Alg == "none":
		return h, nil, errors.New("unsigned JWTs (alg none) are not accepted")
	case h.Alg != HS256:
		return h, nil, fmt.Errorf("alg %q is not accepted %s", h.Alg, which)
	case len(secret) == 0:
		return h, nil, errors.New("the client has no secret")
	}
	sig, err := b64s.DecodeString(parts[2])
	if err != nil {
		return h, nil, errors.New("the JWT signature is not base64url")
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return h, nil, errors.New("the JWT signature does not verify with the client's secret")
	}
	claims, err := clientJWTClaims(parts[1])
	if err != nil {
		return h, nil, err
	}
	return h, claims, nil
}
