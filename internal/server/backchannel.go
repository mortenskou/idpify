package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// OpenID Connect Back-Channel Logout 1.0: when a session ends at the IdP,
// every client that received a code in it and has a back-channel logout URI
// is sent a signed logout token. Every place that ends a session on purpose
// (logout, SAML logout, admin revoke, disabling or deleting the user) calls
// notifyLogout; expiry, replacement by a new sign-in and /test/reset don't.

const (
	// defaultBCLTimeout bounds each logout token delivery.
	defaultBCLTimeout = 5 * time.Second
	// logoutTokenTTL is how long a logout token is valid.
	logoutTokenTTL = 2 * time.Minute
	// backchannelLogoutEvent is the event a logout token carries.
	backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"
)

// notifyLogout sends a logout token to each client of the ended session
// that has a back-channel logout URI, in parallel, and returns the display
// names of the clients that confirmed (2xx) and of those that did not.
func (s *Server) notifyLogout(ctx context.Context, sess *Session) (done, failed []string) {
	if sess == nil {
		return nil, nil
	}
	if f := s.prof.sessionEnded; f != nil {
		f(s, sess)
	}
	var clients []*store.Client
	for _, app := range sess.Apps {
		id, ok := strings.CutPrefix(app, "oidc:")
		if !ok {
			continue
		}
		c, err := s.store.Client(id)
		if err != nil || c.BackchannelLogoutURI == "" {
			continue
		}
		clients = append(clients, c)
	}
	if len(clients) == 0 {
		return nil, nil
	}
	keys := s.keys()
	ok := make([]bool, len(clients))
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok[i] = s.deliverLogout(ctx, keys, c, sess)
		}()
	}
	wg.Wait()
	for i, c := range clients {
		name := displayName(c.Name, c.ID)
		if ok[i] {
			done = append(done, name)
		} else {
			failed = append(failed, name)
		}
	}
	return done, failed
}

// logoutToken builds the logout token for one client: its own audience and
// jti, the session's user and sid (as in its ID tokens), and no nonce. The
// client's logout_* fault breaks it on purpose; other faults don't apply.
func (s *Server) logoutToken(keys *keySnapshot, c *store.Client, sess *Session) (string, error) {
	now := s.now()
	iss, aud, iat := s.oidcIssuer, c.ID, now
	switch c.Fault {
	case faultLogoutExpired:
		iat = now.Add(-time.Hour - logoutTokenTTL)
	case faultLogoutWrongAudience:
		aud = "urn:idpify:wrong-audience"
	case faultLogoutWrongIssuer:
		iss += "/wrong-issuer"
	}
	claims := map[string]any{
		"iss": iss, "aud": aud, "iat": iat.Unix(), "exp": iat.Add(logoutTokenTTL).Unix(),
		"jti": store.RandomToken(16), "sub": s.subjectOf(sess.UserID), "sid": sess.Handle,
		"events": map[string]any{backchannelLogoutEvent: map[string]any{}},
	}
	if c.Fault == faultLogoutNonce {
		claims["nonce"] = store.RandomToken(16)
	}
	// Signed like the client's ID tokens (OIDC Back-Channel Logout 1.0).
	tok, err := signAs(keys, c, algOr(c.IDTokenAlg), claims, "logout+jwt")
	if err == nil && c.Fault == faultLogoutBadSignature {
		tok = jose.Tamper(tok)
	}
	return tok, err
}

// outboundClient is the HTTP client of back-channel logout, CIBA pings and
// the fetches of a client's keys and request objects: the back-channel
// timeout, the shared transport, and no redirects. For a client that
// registered itself, unless registration.allow_local_urls is set, it is
// the guarded transport, which does not connect to local addresses.
func (s *Server) outboundClient(c *store.Client) *http.Client {
	t := s.bclTransport
	if c != nil && c.Registration != nil && !s.cfg.Registration.AllowLocalURLs {
		t = s.guardedTransport
	}
	return &http.Client{
		Timeout:       time.Duration(s.bclTimeout.Load()),
		Transport:     traceTransport{t},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// errLocalAddress refuses a connection of the guarded transport.
var errLocalAddress = errors.New("the address is a loopback, private or link-local one, which IdPify does not call for a registered client")

// guardedTransport is a transport without a proxy whose connections to a
// local address are refused after the name is resolved, so a name that
// resolves to one at connect time is refused too.
func guardedTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || config.LocalAddr(ap.Addr()) {
				return errLocalAddress
			}
			return nil
		}}
	t.DialContext = d.DialContext
	return t
}

// deliverLogout POSTs the logout token to the client's URI and reports
// whether it answered 2xx. Redirects are not followed and nothing is
// retried; failures are logged.
func (s *Server) deliverLogout(ctx context.Context, keys *keySnapshot, c *store.Client, sess *Session) bool {
	tok, err := s.logoutToken(keys, c, sess)
	if err != nil {
		s.log.ErrorContext(ctx, "back-channel logout: signing the logout token", "client", c.ID, "err", err)
		return false
	}
	client := s.outboundClient(c)
	req, err := outboundRequest(ctx, http.MethodPost, c.BackchannelLogoutURI, strings.NewReader(url.Values{"logout_token": {tok}}.Encode()))
	if err != nil {
		s.log.WarnContext(ctx, "back-channel logout not confirmed", "client", c.ID, "uri", c.BackchannelLogoutURI, "err", err)
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		s.event(ctx, evLogoutToken, s.username(sess.UserID), c.ID, map[string]any{"error": "no answer", "confirmed": false})
		s.log.WarnContext(ctx, "back-channel logout not confirmed", "client", c.ID, "uri", c.BackchannelLogoutURI, "err", err)
		return false
	}
	io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	res.Body.Close()
	ok := res.StatusCode >= 200 && res.StatusCode <= 299
	s.event(ctx, evLogoutToken, s.username(sess.UserID), c.ID, map[string]any{"status": res.StatusCode, "confirmed": ok})
	if !ok {
		s.log.WarnContext(ctx, "back-channel logout not confirmed", "client", c.ID, "uri", c.BackchannelLogoutURI, "status", res.StatusCode)
	}
	return ok
}
