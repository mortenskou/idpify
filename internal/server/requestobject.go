package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Signed request objects passed by value (JAR, RFC 9101): the request
// parameter is a JWT signed with one of the client's keys, and its claims
// are the authorization request's parameters.

// requestObjectParams verifies a request object for the client and returns
// its parameters, or a description of why it is refused.
func (s *Server) requestObjectParams(ctx context.Context, c *store.Client, tok string) (url.Values, string) {
	if len(c.JWKS) == 0 && c.JWKSURI == "" {
		return nil, "this client has no public keys to verify a request object with; add them to the client first"
	}
	if alg := unverifiedAlg(tok); c.IsFAPI() && !slices.Contains(config.FAPIAlgs, alg) {
		return nil, fmt.Sprintf("request object: a FAPI 2.0 client's request objects must be signed with PS256, ES256 or EdDSA, not %q", alg)
	}
	claims, msg := s.verifyClientJWT(ctx, c, tok)
	if msg != "" {
		return nil, "request object: " + msg
	}
	if c.FAPIMessageSigning() {
		if msg := fapiObjectTimes(claims, s.realNow()); msg != "" {
			return nil, "request object: " + msg
		}
	}
	if !audienceHas(claims["aud"], []string{s.oidcIssuer, s.cfg.Issuer}) {
		return nil, "request object: aud must be the issuer " + s.oidcIssuer
	}
	for _, name := range []string{"iss", "client_id"} {
		if v, ok := claims[name]; ok && v != c.ID {
			return nil, fmt.Sprintf("request object: %s must be the client ID %s", name, c.ID)
		}
	}
	now := s.realNow() // the app's clock, not the test clock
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
			if name == "claims" {
				// The claims parameter as an object (OpenID Connect Core
				// 6.1): passed on as its JSON text.
				b, err := json.Marshal(v)
				if err != nil {
					return nil, "request object: claims must be a JSON object"
				}
				q.Set(name, string(b))
				continue
			}
			if name == "aud" {
				continue // checked above
			}
			return nil, fmt.Sprintf("request object: %s must be a string or a number", name)
		}
	}
	q.Set("client_id", c.ID)
	return q, ""
}

// Request objects by reference (RFC 9101 section 5.2): a request_uri that is
// one of the client's registered request URIs is fetched at every use with
// the outbound client (no redirects, the outbound timeout), status 200 and
// at most requestObjectMaxBody bytes, and its body is then a request object
// passed by value. A URL the request alone names is never fetched.

const (
	requestObjectMaxBody = 64 << 10
	// errRequestURIFetch is the one description a caller gets for every
	// failure to fetch a registered request_uri.
	errRequestURIFetch = "the request object could not be fetched from the request_uri; the reason is in the identity provider's log"
)

// registeredRequestURI reports whether q's request_uri is to be fetched:
// one of the client's registered request URIs, compared exactly, in a
// request that is not itself a request object or a pushed request, at
// IdPify's own authorization endpoint.
func (s *Server) registeredRequestURI(c *store.Client, q url.Values, src authzSource) bool {
	return !src.object && !src.pushed && !src.provider && !src.par && q.Has("request_uri") &&
		slices.Contains(c.RequestURIs, q.Get("request_uri"))
}

// fetchRequestObject GETs a registered request URI without its fragment and
// returns the request object it holds; a failure is logged.
func (s *Server) fetchRequestObject(ctx context.Context, c *store.Client, uri string) (string, bool) {
	tok, err := s.getRequestObject(ctx, c, uri)
	if err != nil {
		s.log.WarnContext(ctx, "request object could not be fetched", "client", c.ID, "request_uri", uri, "err", err)
		return "", false
	}
	return tok, true
}

func (s *Server) getRequestObject(ctx context.Context, c *store.Client, uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	u.Fragment, u.RawFragment = "", ""
	req, err := outboundRequest(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/oauth-authz-req+jwt, application/jwt")
	res, err := s.outboundClient(c).Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the answer was status %d, not 200", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, requestObjectMaxBody+1))
	if err != nil {
		return "", fmt.Errorf("reading the answer: %w", err)
	}
	if len(body) > requestObjectMaxBody {
		return "", fmt.Errorf("the answer is over %d KiB", requestObjectMaxBody>>10)
	}
	return strings.TrimSpace(string(body)), nil
}
