package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Client key sets by URL (jwks_uri): fetched when first needed, kept for
// jwksFresh, fetched again when a JWT's key is missing from them, at most
// once per jwksRefetch. The caller of a failed fetch learns nothing about
// the URL's answer; the log and the client's admin page have the reason.

const (
	jwksFresh   = 5 * time.Minute
	jwksRefetch = 10 * time.Second
	jwksMaxBody = 64 << 10
	// errJWKSFetch is the one description a caller gets for every failure
	// to fetch or use a client's key set from its URL.
	errJWKSFetch = "the client's keys could not be fetched from its jwks_uri; the reason is in the identity provider's log and on the client's admin page"
)

// jwksEntry is one client's fetched key set. mu makes concurrent users of
// the entry share one fetch; the fields are read and written under it.
type jwksEntry struct {
	mu      sync.Mutex
	url     string
	keys    jose.ClientKeys
	ok      bool      // keys is a usable set from the last good fetch
	fetched time.Time // the last fetch, good or not
	err     error     // the last fetch's failure, nil after a good one
	good    time.Time // the last good fetch
}

// jwksCache maps client IDs to their entries. /test/reset clears it.
type jwksCache struct {
	mu sync.Mutex
	m  map[string]*jwksEntry
}

func (c *jwksCache) entry(clientID, url string) *jwksEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*jwksEntry{}
	}
	e := c.m[clientID]
	if e == nil || e.url != url {
		e = &jwksEntry{url: url}
		c.m[clientID] = e
	}
	return e
}

func (c *jwksCache) clear() {
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
}

// jwksStatus is the last fetch of a client's key set, for its admin page.
type jwksStatus struct {
	Fetched time.Time
	Keys    int
	Err     string
}

func (s *Server) jwksStatus(c *store.Client) *jwksStatus {
	if c.JWKSURI == "" {
		return nil
	}
	s.jwks.mu.Lock()
	e := s.jwks.m[c.ID]
	s.jwks.mu.Unlock()
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.url != c.JWKSURI || e.fetched.IsZero() {
		return nil
	}
	st := &jwksStatus{Fetched: e.fetched, Keys: e.keys.Len()}
	if e.err != nil {
		st.Err = e.err.Error()
	}
	return st
}

// fetchJWKS GETs a key set: no redirects, the outbound timeout, status
// 200, at most jwksMaxBody bytes, checked like inline keys.
func (s *Server) fetchJWKS(ctx context.Context, c *store.Client, url string) (jose.ClientKeys, error) {
	req, err := outboundRequest(ctx, http.MethodGet, url, nil)
	if err != nil {
		return jose.ClientKeys{}, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	res, err := s.outboundClient(c).Do(req)
	if err != nil {
		return jose.ClientKeys{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return jose.ClientKeys{}, fmt.Errorf("the answer was status %d, not 200", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, jwksMaxBody+1))
	if err != nil {
		return jose.ClientKeys{}, fmt.Errorf("reading the answer: %w", err)
	}
	if len(body) > jwksMaxBody {
		return jose.ClientKeys{}, fmt.Errorf("the answer is over %d KiB", jwksMaxBody>>10)
	}
	return jose.ParseClientKeys(body)
}

// refetchJWKS fetches the entry's set again (e.mu held) and records the
// result. A failure, or a set that is refused, leaves no usable keys until
// a fetch succeeds: an app that stopped publishing a key, or whose URL
// fails, does not keep the old set working.
func (s *Server) refetchJWKS(ctx context.Context, c *store.Client, e *jwksEntry, now time.Time) {
	ks, err := s.fetchJWKS(ctx, c, e.url)
	e.fetched, e.err = now, err
	if err != nil {
		e.keys, e.ok = jose.ClientKeys{}, false
		s.log.WarnContext(ctx, "client key set could not be fetched", "client", c.ID, "jwks_uri", e.url, "err", err)
		return
	}
	e.keys, e.ok, e.good = ks, true, now
}

// verifyClientJWT verifies a JWT signed by the client with its inline keys
// or the keys at its jwks_uri. The error is the description for the caller.
func (s *Server) verifyClientJWT(ctx context.Context, c *store.Client, tok string) (map[string]any, string) {
	var claims map[string]any
	var err error
	_, msg := s.clientKeys(ctx, c, func(ks jose.ClientKeys) bool {
		_, claims, err = jose.VerifyClientJWT(tok, ks)
		return !errors.Is(err, jose.ErrNoClientKey)
	})
	if msg != "" {
		return nil, msg
	}
	if err != nil {
		return nil, err.Error()
	}
	return claims, ""
}

// clientKeys gives the client's inline keys or the keys at its jwks_uri
// (cached), and calls use with them. When use reports that the set lacks
// the key it needs, a jwks_uri set is fetched again (at most every
// jwksRefetch: the app may have rotated its keys) and use called once
// more. The message is the description for the caller when there are no
// usable keys.
func (s *Server) clientKeys(ctx context.Context, c *store.Client, use func(jose.ClientKeys) bool) (jose.ClientKeys, string) {
	if c.JWKSURI == "" {
		ks, err := jose.ParseClientKeys(c.JWKS)
		if err != nil {
			return ks, "the client's key set is not usable: " + err.Error()
		}
		use(ks)
		return ks, ""
	}
	e := s.jwks.entry(c.ID, c.JWKSURI)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := s.now()
	refetchable := func() bool { return now.Sub(e.fetched) >= jwksRefetch }
	if (!e.ok || now.Sub(e.good) >= jwksFresh) && (e.fetched.IsZero() || refetchable()) {
		s.refetchJWKS(ctx, c, e, now)
	}
	if !e.ok {
		return jose.ClientKeys{}, errJWKSFetch
	}
	if !use(e.keys) && refetchable() {
		s.refetchJWKS(ctx, c, e, now)
		if e.err != nil {
			return jose.ClientKeys{}, errJWKSFetch
		}
		use(e.keys)
	}
	return e.keys, ""
}
