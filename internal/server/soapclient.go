package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// SAML Single Logout over the SOAP binding, IdP to SP: a signed
// LogoutRequest in a SOAP 1.1 envelope, POSTed to the SP's configured
// slo_soap_url and answered in the HTTP response. The target is always the
// stored URL, never an address from a message.

const (
	// defaultSOAPTimeout bounds each SOAP logout call.
	defaultSOAPTimeout = 5 * time.Second
	// maxSOAPAnswer is the largest answer read from an SP.
	maxSOAPAnswer = 1 << 20
	// soapAction is the SOAPAction the SAML SOAP binding names.
	soapAction = `"http://www.oasis-open.org/committees/security"`
)

// logoutRequestTo builds the LogoutRequest for participant p of a session
// at sp, addressed to destination, with the NameID encrypted when the
// provider asks for it. It is not signed yet.
func (s *Server) logoutRequestTo(sp *store.ServiceProvider, p SAMLParticipant, sessionIndex, destination string) (*saml.Node, error) {
	msg := saml.BuildLogoutRequest(s.samlIssuer, destination, p.NameID, p.Format, sessionIndex, s.now())
	if sp.EncryptNameID {
		// Read at send time, so the provider's current setting applies.
		enc, err := spEncryption(sp)
		if err == nil {
			err = saml.EncryptNameID(msg, *enc)
		}
		if err != nil {
			return nil, fmt.Errorf("can't encrypt the NameID: %w", err)
		}
	}
	return msg, nil
}

// soapLogout sends participant p's LogoutRequest to sp's SOAP logout URL and
// reports whether the provider confirmed it. Failures are logged.
func (s *Server) soapLogout(ctx context.Context, sp *store.ServiceProvider, p SAMLParticipant, sessionIndex string) bool {
	err := s.soapLogoutCall(ctx, sp, p, sessionIndex)
	s.event(ctx, evSAMLLogout, "", sp.EntityID, map[string]any{"binding": "soap", "confirmed": err == nil})
	if err != nil {
		s.log.WarnContext(ctx, "SOAP logout not confirmed", "sp", sp.EntityID, "url", sp.SLOSOAPURL, "err", err)
		return false
	}
	return true
}

func (s *Server) soapLogoutCall(ctx context.Context, sp *store.ServiceProvider, p SAMLParticipant, sessionIndex string) error {
	msg, err := s.logoutRequestTo(sp, p, sessionIndex, sp.SLOSOAPURL)
	if err != nil {
		return err
	}
	keys := s.keys()
	if err := saml.Sign(msg, keys.current.key, keys.current.certDER); err != nil {
		return err
	}
	client := &http.Client{
		Timeout:       time.Duration(s.soapTimeout.Load()),
		Transport:     traceTransport{s.bclTransport},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := outboundRequest(ctx, http.MethodPost, sp.SLOSOAPURL, strings.NewReader(saml.SOAPEnvelope(msg)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", soapAction)
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSOAPAnswer+1))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP status %d", res.StatusCode)
	}
	if len(body) > maxSOAPAnswer {
		return errors.New("answer larger than 1 MiB")
	}
	m, err := saml.ParseSOAP(body)
	if err != nil {
		return err
	}
	if code, text := m.Fault(); code != "" {
		return fmt.Errorf("SOAP Fault %s: %s", code, text)
	}
	resp, err := m.LogoutResponse()
	if err != nil {
		return err
	}
	return s.checkLogoutAnswer(resp, msg.Attr("ID"), sp.EntityID, func(cert *x509.Certificate) (bool, error) {
		return xmlSigned(m.VerifySignature(cert))
	})
}

// endSessionNotify tells everyone of a session that ended without a browser
// (an administrator revoking it or all of its user's sessions, its user
// disabled or deleted): the clients over the back channel (notifyLogout),
// then the SAML participants with a SOAP logout URL (soapLogoutAll). It
// returns who confirmed and who did not, per channel. No front-channel
// logout: there is no browser to walk.
func (s *Server) endSessionNotify(ctx context.Context, sess *Session) (bc, soap recipients) {
	bc.Confirmed, bc.Unconfirmed = s.notifyLogout(ctx, sess)
	soap.Confirmed, soap.Unconfirmed = s.soapLogoutAll(ctx, sess)
	return bc, soap
}

// soapLogoutAll tells every SAML participant of an ended session that has a
// SOAP logout URL, one at a time, and returns the entity IDs of those that
// confirmed and of those that did not. Used where there is no browser to
// walk (endSessionNotify); failures are logged.
func (s *Server) soapLogoutAll(ctx context.Context, sess *Session) (done, failed []string) {
	if sess == nil {
		return nil, nil
	}
	for _, p := range sess.SAMLParts {
		if sp, err := s.store.SP(p.EntityID); err == nil && sp.SLOSOAPURL != "" {
			if s.soapLogout(ctx, sp, p, sess.SAMLIndex) {
				done = append(done, sp.EntityID)
			} else {
				failed = append(failed, sp.EntityID)
			}
		}
	}
	return done, failed
}
