package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

var errHintNotVerified = errors.New("the ID token hint does not verify")

// verifyIDTokenHint verifies an ID token this provider issued that comes
// back as a hint (id_token_hint at sign-out and CIBA): with the published
// key its kid names, as set.Verify does, or, for a client whose ID tokens
// are HS256, with that client's secret. Whether HMAC is tried, and with
// which secret, follows from the stored client the token is addressed to,
// never from its header. Like set.Verify it checks no time claim.
func (s *Server) verifyIDTokenHint(tok string) (jose.Header, map[string]any, error) {
	h, claims, err := s.keys().set.Verify(tok)
	if err == nil {
		return h, claims, nil
	}
	c := s.hs256HintClient(tok)
	if c == nil {
		return h, nil, err
	}
	h, _, err = jose.VerifySecret(tok, []byte(c.Secret))
	if err != nil {
		return h, nil, errHintNotVerified
	}
	claims = jwtPayload(tok)
	if claims == nil || !idTokenFor(claims, c.ID) {
		return h, nil, errHintNotVerified
	}
	return h, claims, nil
}

// hs256HintClient is the client an unverified token is addressed to (its
// aud, or its azp when aud is a list), if that client's ID tokens are HS256
// keyed with a secret, else nil. Nothing else of the token is used before
// its MAC is checked with that client's secret.
func (s *Server) hs256HintClient(tok string) *store.Client {
	if !slices.Contains(s.cfg.IDTokenAlgorithms(), jose.HS256) {
		return nil
	}
	claims := jwtPayload(tok)
	var id string
	switch aud := claims["aud"].(type) {
	case string:
		id = aud
	case []any:
		id, _ = claims["azp"].(string)
	}
	if id == "" {
		return nil
	}
	c, err := s.store.Client(id)
	if err != nil || c.IDTokenAlg != jose.HS256 || c.Secret == "" {
		return nil
	}
	return c
}

// jwtPayload decodes a compact JWT's payload without verifying anything,
// or returns nil.
func jwtPayload(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(b, &claims) != nil {
		return nil
	}
	return claims
}
