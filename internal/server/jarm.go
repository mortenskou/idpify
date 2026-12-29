package server

import (
	"time"

	"github.com/mortenskou/idpify/internal/jose"
)

// JWT Secured Authorization Response Mode (JARM): the authorization
// response as a signed JWT in one parameter, response.

// The JARM response modes: the response JWT in the redirect URI's query,
// its fragment, or a posted form, and jwt for the response type's default
// (query for code, fragment for the others).
const (
	jarmQuery    = "query.jwt"
	jarmFragment = "fragment.jwt"
	jarmFormPost = "form_post.jwt"
	jarmDefault  = "jwt"
)

// jarmModes are the JARM response modes as discovery lists them.
var jarmModes = []string{jarmDefault, jarmQuery, jarmFragment, jarmFormPost}

// jarmLifetime is how long a response JWT is valid (exp).
const jarmLifetime = 10 * time.Minute

// jarmResponse signs the response parameters of p's client as a JARM
// response JWT: the parameters as claims, then iss, aud and exp. The
// client's jarm_* fault breaks it on purpose; other faults don't apply.
func (s *Server) jarmResponse(p *Pending, params map[string]string) (string, error) {
	alg, fault := jose.RS256, ""
	if c, err := s.store.Client(p.ClientID); err == nil {
		alg, fault = algOr(c.AuthorizationAlg), c.Fault
	}
	claims := map[string]any{}
	for k, v := range params {
		claims[k] = v
	}
	iat := s.now()
	iss, aud := s.oidcIssuer, p.ClientID
	switch fault {
	case faultJARMExpired:
		iat = iat.Add(-time.Hour - jarmLifetime)
	case faultJARMWrongAudience:
		aud = "urn:idpify:wrong-audience"
	case faultJARMWrongIssuer:
		iss += "/wrong-issuer"
	}
	claims["iss"], claims["aud"] = iss, aud
	claims["iat"], claims["exp"] = iat.Unix(), iat.Add(jarmLifetime).Unix()
	if fault == faultJARMAlgNone {
		return jose.SignNone(claims, "JWT")
	}
	tok, err := s.keys().set.SignAlg(alg, claims, "JWT")
	if err == nil && fault == faultJARMBadSignature {
		tok = jose.Tamper(tok)
	}
	return tok, err
}
