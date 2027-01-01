package server

import (
	"errors"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// Opaque access tokens: under a profile whose accessToken hook asks for
// them (Auth0's tokens for a user without an API), the access token is a
// random string rather than a JWT. Only userinfo, introspection and
// revocation accept it, by looking it up here. They live in memory, are
// cleared by /test/reset, and are persisted only under a profile with
// opaqueAccess (Google), where every access token is opaque and token
// exchange accepts them too.

// opaqueGrant is what an opaque access token stands for.
type opaqueGrant struct {
	ClientID, UserID, Scope, SID, Org string
	// JKT is the thumbprint of the DPoP key the token is bound to.
	JKT string
	// X5T is the x5t#S256 of the TLS client certificate it is bound to.
	X5T              string
	IssuedAt, Expiry time.Time
	// Under opaqueAccess only: the token's aud and iss (each "" for none
	// and the issuer), the sign-in's auth_time and amr, and the grant the
	// token belongs to (shared with its refresh token, for revocation).
	Aud      string    `json:",omitempty"`
	Issuer   string    `json:",omitempty"`
	AuthTime time.Time `json:",omitzero"`
	AMR      []string  `json:",omitempty"`
	Grant    string    `json:",omitempty"`
	// Act is the token's act claim (token exchange with an actor).
	Act map[string]any `json:",omitempty"`
}

// issueOpaque stores a new opaque access token and returns it: 32 random
// bytes in base64url, so it never has a dot and never parses as a JWT. An
// already expired token (the expired fault) is kept for a minute so it is
// refused as expired rather than unknown.
func (s *Server) issueOpaque(g *opaqueGrant) string {
	tok := store.RandomToken(32)
	if p := s.prof.opaquePrefix; p != "" {
		tok = githubTokenString(p)
	}
	ttl := g.Expiry.Sub(s.now())
	if ttl < time.Minute {
		ttl = time.Minute
	}
	s.opaque.put(tok, g, ttl)
	return tok
}

var errOpaqueExpired = errors.New("the access token has expired")

// opaqueClaims looks an opaque access token up and returns the claims a
// JWT access token would have for it (sub as the profile writes it), for
// userinfo and introspection; found false when tok is no opaque token.
func (s *Server) opaqueClaims(tok string) (claims map[string]any, found bool, err error) {
	g, ok := s.opaque.get(tok)
	if !ok {
		return nil, false, nil
	}
	if !s.now().Before(g.Expiry) {
		return nil, true, errOpaqueExpired
	}
	claims = map[string]any{
		"iss": s.oidcIssuer, "sub": s.subjectOf(g.UserID), "client_id": g.ClientID, "scope": g.Scope,
		"iat": g.IssuedAt.Unix(), "exp": g.Expiry.Unix(),
	}
	if g.UserID == "" {
		claims["sub"] = g.ClientID // an app-only token, as a JWT has it
	}
	if g.Issuer != "" {
		claims["iss"] = g.Issuer
	}
	if g.Aud != "" {
		claims["aud"] = g.Aud
	}
	if !g.AuthTime.IsZero() {
		claims["auth_time"], claims["amr"] = g.AuthTime.Unix(), g.AMR
	}
	if g.SID != "" {
		claims["sid"] = g.SID
	}
	if cnf := cnfOf(g.JKT, g.X5T); cnf != nil {
		claims["cnf"] = cnf
	}
	if g.Act != nil {
		claims["act"] = g.Act
	}
	return claims, true, nil
}
