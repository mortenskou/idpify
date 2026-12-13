package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Signed request objects passed by value (JAR, RFC 9101): the request
// parameter is a JWT signed with one of the client's keys, and its claims
// are the authorization request's parameters.

// requestObjectParams verifies a request object for the client and returns
// its parameters, or a description of why it is refused.
func (s *Server) requestObjectParams(c *store.Client, tok string) (url.Values, string) {
	if len(c.JWKS) == 0 {
		return nil, "this client has no public keys to verify a request object with; add them to the client first"
	}
	ks, err := jose.ParseClientKeys(c.JWKS)
	if err != nil {
		return nil, "the client's key set is not usable: " + err.Error()
	}
	_, claims, err := jose.VerifyClientJWT(tok, ks)
	if err != nil {
		return nil, "request object: " + err.Error()
	}
	if !audienceHas(claims["aud"], []string{s.oidcIssuer, s.cfg.Issuer}) {
		return nil, "request object: aud must be the issuer " + s.oidcIssuer
	}
	for _, name := range []string{"iss", "client_id"} {
		if v, ok := claims[name]; ok && v != c.ID {
			return nil, fmt.Sprintf("request object: %s must be the client ID %s", name, c.ID)
		}
	}
	now := time.Now()
	if exp, ok := claims["exp"]; ok {
		if v, ok := jose.NumericClaim(claims, "exp"); !ok || now.Add(-jwtLeeway).Unix() >= v {
			return nil, fmt.Sprintf("request object: it expired (exp %v)", exp)
		}
	}
	if _, ok := claims["nbf"]; ok {
		if v, ok := jose.NumericClaim(claims, "nbf"); !ok || v > now.Add(jwtLeeway).Unix() {
			return nil, "request object: it is not valid yet (nbf)"
		}
	}
	for _, name := range []string{"request", "request_uri"} {
		if _, ok := claims[name]; ok {
			return nil, "request object: it must not hold " + name
		}
	}
	q := url.Values{}
	for name, v := range claims {
		switch v := v.(type) {
		case string:
			q.Set(name, v)
		case json.Number:
			i, err := v.Int64()
			if err != nil {
				return nil, fmt.Sprintf("request object: %s must be an integer", name)
			}
			q.Set(name, fmt.Sprint(i))
		case bool:
			q.Set(name, fmt.Sprint(v))
		default:
			if name == "claims" || name == "aud" {
				continue // the claims parameter is not supported; aud is checked above
			}
			return nil, fmt.Sprintf("request object: %s must be a string or a number", name)
		}
	}
	q.Set("client_id", c.ID)
	return q, ""
}
