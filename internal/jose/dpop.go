package jose

// DPoP (RFC 9449): proofs that a client holds a key, carried in the DPoP
// header as a JWT signed with the key in its own jwk header, and the RFC
// 7638 thumbprint that binds tokens to that key. Only the JWT is checked
// here; the claims that depend on the request (htm, htu, iat, jti, ath,
// nonce) are the caller's.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// DPoPProof is a proof whose signature verified with the key it carries.
type DPoPProof struct {
	Alg string
	// Key is the proof's public key, JKT its thumbprint.
	Key ClientKey
	JKT string
	// Claims are the proof's claims, numbers as json.Number.
	Claims map[string]any
}

// dpopRefusedHeaders are header members a proof must not have: crit (no
// extensions are understood) and keys or certificates by reference or
// chain, since the key is the jwk member and nothing is fetched.
var dpopRefusedHeaders = []string{"crit", "jku", "x5c", "x5u"}

// VerifyDPoPProof checks a DPoP proof JWT: typ dpop+jwt, alg one of
// ClientAlgs, a public key in jwk that passes the client-key rules (RSA of
// 2048 to 8192 bits, P-256, P-384 or Ed25519, no private parts) and fits alg, no crit, jku,
// x5c or x5u, and a signature that verifies with that key. kid is ignored.
// Errors name the failed rule. No claim is checked.
func VerifyDPoPProof(proof string) (DPoPProof, error) {
	var p DPoPProof
	parts := strings.Split(proof, ".")
	if len(parts) == 5 {
		return p, errors.New("encrypted JWTs (JWE) are not DPoP proofs; sign the proof")
	}
	if len(parts) != 3 {
		return p, errors.New("not a signed JWT: it must have three dot-separated parts")
	}
	hb, err := b64s.DecodeString(parts[0])
	if err != nil {
		return p, errors.New("the proof header is not base64url")
	}
	var hm map[string]json.RawMessage
	if err := json.Unmarshal(hb, &hm); err != nil || hm == nil {
		return p, errors.New("the proof header is not a JSON object")
	}
	for _, name := range dpopRefusedHeaders {
		if _, ok := hm[name]; ok {
			return p, fmt.Errorf("the proof header member %s is not accepted; the key goes in jwk", name)
		}
	}
	var h struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(hb, &h); err != nil {
		return p, errors.New("the proof header members alg and typ must be strings")
	}
	if h.Typ != "dpop+jwt" {
		return p, fmt.Errorf("typ must be dpop+jwt, not %q", h.Typ)
	}
	switch {
	case h.Alg == "none":
		return p, errors.New("unsigned proofs (alg none) are not accepted")
	case strings.HasPrefix(strings.ToUpper(h.Alg), "HS"):
		return p, fmt.Errorf("alg %s (HMAC) is not accepted; sign with %s", h.Alg, clientAlgList)
	case !slices.Contains(ClientAlgs, h.Alg):
		return p, fmt.Errorf("alg %q is not supported; use %s", h.Alg, clientAlgList)
	}
	var jwk map[string]json.RawMessage
	if raw, ok := hm["jwk"]; !ok {
		return p, errors.New("the proof header needs jwk, the public key")
	} else if err := json.Unmarshal(raw, &jwk); err != nil || jwk == nil {
		return p, errors.New("the proof header member jwk must be a JSON object")
	}
	key, err := parseClientKey(jwk, false)
	if err != nil {
		return p, fmt.Errorf("jwk: %v", err)
	}
	if key.Alg != "" && key.Alg != h.Alg {
		return p, fmt.Errorf("alg %s does not fit the jwk's alg %s", h.Alg, key.Alg)
	}
	sig, err := b64s.DecodeString(parts[2])
	if err != nil {
		return p, errors.New("the proof signature is not base64url")
	}
	fits, ok := verifySignature(h.Alg, key, parts[0]+"."+parts[1], sig)
	if !fits {
		return p, fmt.Errorf("alg %s does not fit the jwk's key type", h.Alg)
	}
	if !ok {
		return p, errors.New("the proof signature does not verify with its jwk")
	}
	cb, err := b64s.DecodeString(parts[1])
	if err != nil {
		return p, errors.New("the proof payload is not base64url")
	}
	claims := map[string]any{}
	dec := json.NewDecoder(bytes.NewReader(cb))
	dec.UseNumber()
	if err := dec.Decode(&claims); err != nil || claims == nil {
		return p, errors.New("the proof payload is not a JSON object")
	}
	return DPoPProof{Alg: h.Alg, Key: key, JKT: Thumbprint(key), Claims: claims}, nil
}

// Thumbprint returns the RFC 7638 JWK SHA-256 thumbprint of k, base64url
// without padding: the hash of the key's required members in lexicographic
// order with no whitespace. n and e carry no leading zero bytes; x and y
// have the curve's size; an Ed25519 key's members are crv, kty and x (RFC
// 8037 section 2).
func Thumbprint(k ClientKey) string {
	var s string
	switch {
	case k.RSA != nil:
		s = `{"e":"` + b64.EncodeToString(big.NewInt(int64(k.RSA.E)).Bytes()) + `","kty":"RSA","n":"` + b64.EncodeToString(k.RSA.N.Bytes()) + `"}`
	case k.Ed != nil:
		s = `{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(k.Ed) + `"}`
	default:
		raw, _ := k.EC.Bytes()
		n := (len(raw) - 1) / 2
		s = `{"crv":"` + crvOf(k.EC.Curve) + `","kty":"EC","x":"` + b64.EncodeToString(raw[1:1+n]) + `","y":"` + b64.EncodeToString(raw[1+n:]) + `"}`
	}
	sum := sha256.Sum256([]byte(s))
	return b64.EncodeToString(sum[:])
}
