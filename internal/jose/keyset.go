package jose

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Pair is one algorithm's signing key and, after rotations and until
// retirement, the keys it replaced, newest first.
type Pair struct {
	Current  *Signer
	Previous []*Signer
}

// KeySet is the published keys: the RS256 pair in Current and Previous and
// the pairs of the other enabled algorithms in Others. Every key is
// published; tokens are signed with the current key of their algorithm.
type KeySet struct {
	Current  *Signer
	Previous []*Signer // newest first; none without a rotation
	// Others maps the other enabled algorithms to their keys.
	Others map[string]Pair
}

// Pair returns the keys of alg and whether alg is enabled.
func (ks KeySet) Pair(alg string) (Pair, bool) {
	if alg == RS256 {
		return Pair{ks.Current, ks.Previous}, ks.Current != nil
	}
	p, ok := ks.Others[alg]
	return p, ok && p.Current != nil
}

// Enabled returns the algorithms with a key, in publishing order (RS256,
// PS256, ES256).
func (ks KeySet) Enabled() []string {
	var out []string
	for _, alg := range Algs {
		if _, ok := ks.Pair(alg); ok {
			out = append(out, alg)
		}
	}
	return out
}

// Signers returns the published keys: the current keys in the order of
// Algs, then the newest previous key of each algorithm in the same order,
// then the next older ones, and so on.
func (ks KeySet) Signers() []*Signer {
	var out []*Signer
	var pairs []Pair
	for _, alg := range ks.Enabled() {
		p, _ := ks.Pair(alg)
		out = append(out, p.Current)
		pairs = append(pairs, p)
	}
	for i := 0; ; i++ {
		more := false
		for _, p := range pairs {
			if i < len(p.Previous) {
				out = append(out, p.Previous[i])
				more = true
			}
		}
		if !more {
			return out
		}
	}
}

// Sign signs with the current RS256 key.
func (ks KeySet) Sign(claims map[string]any, typ string) (string, error) {
	return ks.Current.Sign(claims, typ)
}

// SignAlg signs with the current key of alg.
func (ks KeySet) SignAlg(alg string, claims map[string]any, typ string) (string, error) {
	p, ok := ks.Pair(alg)
	if !ok {
		return "", fmt.Errorf("jwt: no %s signing key", alg)
	}
	return p.Current.Sign(claims, typ)
}

// SignWithKID signs with the current RS256 key but puts kid in the header;
// for the unknown_kid fault.
func (ks KeySet) SignWithKID(claims map[string]any, typ, kid string) (string, error) {
	return ks.SignAlgWithKID(RS256, claims, typ, kid)
}

// SignAlgWithKID signs with the current key of alg but puts kid in the
// header; for the unknown_kid fault.
func (ks KeySet) SignAlgWithKID(alg string, claims map[string]any, typ, kid string) (string, error) {
	p, ok := ks.Pair(alg)
	if !ok {
		return "", fmt.Errorf("jwt: no %s signing key", alg)
	}
	s := *p.Current
	s.KID = kid
	return s.Sign(claims, typ)
}

// Verify checks a token against the published keys; the key decides the
// algorithm. alg none and HMAC are refused outright. A token with a kid
// must verify with the published key of that kid, whose algorithm must be
// the token's alg; a token without one is accepted if it verifies with a
// published key of its alg.
func (ks KeySet) Verify(token string) (Header, map[string]any, error) {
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
	if h.Alg == "none" || strings.HasPrefix(strings.ToUpper(h.Alg), "HS") {
		return h, nil, fmt.Errorf("jwt: unsupported alg %q", h.Alg)
	}
	var lastErr error = fmt.Errorf("jwt: no %s signing key", h.Alg)
	for _, s := range ks.Signers() {
		if h.Kid != "" {
			if s.KID != h.Kid {
				continue
			}
			if s.alg() != h.Alg {
				return h, nil, fmt.Errorf("jwt: alg %q does not match the %s key %q", h.Alg, s.alg(), h.Kid)
			}
			return s.Verify(token) // the named key decides
		}
		if s.alg() != h.Alg {
			continue
		}
		hh, claims, err := s.Verify(token)
		if err == nil {
			return hh, claims, nil
		}
		lastErr = err
	}
	if h.Kid != "" {
		return h, nil, fmt.Errorf("jwt: unknown kid %q", h.Kid)
	}
	if errors.Is(lastErr, ErrSignature) {
		return h, nil, ErrSignature
	}
	return h, nil, lastErr
}

// JWKS returns the published keys in the order of Signers.
func (ks KeySet) JWKS() map[string]any {
	var keys []any
	for _, s := range ks.Signers() {
		keys = append(keys, s.JWK())
	}
	return map[string]any{"keys": keys}
}
