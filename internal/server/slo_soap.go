package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/mortenskou/idpify/internal/saml"
)

// handleSAMLSLOSOAP receives a LogoutRequest over the SAML SOAP binding:
// server to server, without a browser or cookies, answered in the HTTP
// response with a signed LogoutResponse in a SOAP envelope.
func (s *Server) handleSAMLSLOSOAP(w http.ResponseWriter, r *http.Request) {
	// The same maximum as the Redirect and POST bindings; reading one byte
	// more tells a body that is too large from one that fits.
	body, err := io.ReadAll(io.LimitReader(r.Body, saml.MaxMessage+1))
	if err != nil {
		s.soapFault(w, "Client", "The request body could not be read: "+err.Error())
		return
	}
	if len(body) > saml.MaxMessage {
		s.soapFault(w, "Client", fmt.Sprintf("The message is too large: send at most %d KiB.", saml.MaxMessage>>10))
		return
	}
	var req *saml.LogoutRequest
	m, err := saml.ParseSOAP(body)
	if errors.Is(err, saml.ErrMustUnderstand) {
		s.soapFault(w, "MustUnderstand", err.Error())
		return
	}
	if err == nil {
		req, err = m.LogoutRequest()
	}
	if err != nil {
		s.soapFault(w, "Client", err.Error()+". Send a SOAP 1.1 Envelope whose Body holds one samlp:LogoutRequest, without a DTD.")
		return
	}
	sp, err := s.store.SP(req.Issuer)
	if err != nil {
		s.soapFault(w, "Client", "Unknown service provider: no service provider with entity ID "+req.Issuer+" is registered.")
		return
	}
	// The SOAP binding has no browser session and no other way to tell
	// who sent the request, so its signature is the requester's
	// authentication (SAML Profiles 4.4.3.1): an unsigned request, or one
	// from a provider without a certificate, is refused whatever
	// require_signed_requests says.
	if strings.TrimSpace(sp.Certificate) == "" {
		s.log.InfoContext(r.Context(), "SOAP SLO: LogoutRequest refused: the service provider has no certificate to verify its signature", "sp", sp.EntityID)
		s.soapAnswer(w, req.ID, saml.StatusRequester, saml.StatusRequestDenied)
		return
	}
	cert, err := saml.ParseCertificate(sp.Certificate)
	if err != nil {
		s.soapFault(w, "Server", "The service provider's certificate is invalid: "+err.Error())
		return
	}
	// The signature is on the LogoutRequest element in the Body, the same
	// element req was read from.
	signed, err := xmlSigned(m.VerifySignature(cert))
	switch {
	case err != nil:
		s.log.InfoContext(r.Context(), "SOAP SLO: LogoutRequest signature invalid", "sp", sp.EntityID, "err", err)
		s.soapAnswer(w, req.ID, saml.StatusRequester, saml.StatusRequestDenied)
		return
	case !signed:
		s.log.InfoContext(r.Context(), "SOAP SLO: unsigned LogoutRequest refused; the SOAP binding needs a signed request", "sp", sp.EntityID)
		s.soapAnswer(w, req.ID, saml.StatusRequester, saml.StatusRequestDenied)
		return
	}
	if msg := s.decryptNameID(req, sp); msg != "" {
		s.soapFault(w, "Client", msg)
		return
	}

	matches := func(x *Session) bool {
		return slices.ContainsFunc(x.SAMLParts, func(p SAMLParticipant) bool {
			return p.EntityID == sp.EntityID && p.NameID == req.NameID.Value
		})
	}
	// With a SessionIndex: that session, if it gave this provider the
	// NameID. Without one: every session that did (SAML Core 3.7.3.2).
	// Cookies play no part.
	var keys []string
	s.sessions.each(func(k string, x *Session) {
		if matches(x) && (len(req.SessionIndexes) == 0 || slices.Contains(req.SessionIndexes, x.SAMLIndex)) {
			keys = append(keys, k)
		}
	})
	partial := false
	for _, k := range keys {
		if sess, ok := s.sessions.take(k); ok {
			s.log.InfoContext(r.Context(), "SOAP SLO: session ended by SP", "sp", sp.EntityID)
			if !s.propagateSOAPLogout(r.Context(), sess, sp.EntityID) {
				partial = true
			}
		}
	}
	second := ""
	if partial {
		second = saml.StatusPartialLogout
	}
	s.soapAnswer(w, req.ID, saml.StatusSuccess, second)
}

// propagateSOAPLogout tells the other participants of a session ended by a
// SOAP LogoutRequest from initiator, without a browser: OIDC clients by
// back-channel logout, SAML providers with a SOAP logout URL by SOAP. A
// provider with only a front-channel logout URL can't be reached without a
// browser. It reports whether everyone who should be told confirmed.
func (s *Server) propagateSOAPLogout(ctx context.Context, sess *Session, initiator string) bool {
	_, failed := s.notifyLogout(ctx, sess)
	ok := len(failed) == 0
	for _, p := range sess.SAMLParts {
		if p.EntityID == initiator {
			continue
		}
		sp, err := s.store.SP(p.EntityID)
		switch {
		case err != nil:
		case sp.SLOSOAPURL != "":
			if !s.soapLogout(ctx, sp, p, sess.SAMLIndex) {
				ok = false
			}
		case sp.SLOURL != "":
			s.log.InfoContext(ctx, "SOAP SLO: provider has only a front-channel logout URL and can't be reached without a browser", "sp", sp.EntityID)
			ok = false
		}
	}
	return ok
}

// soapAnswer writes a signed LogoutResponse to request inResponseTo in a
// SOAP envelope.
func (s *Server) soapAnswer(w http.ResponseWriter, inResponseTo, top, second string) {
	msg := saml.BuildLogoutResponse(s.samlIssuer, "", inResponseTo, top, second, s.now())
	keys := s.keys()
	if err := saml.Sign(msg, keys.current.key, keys.current.certDER); err != nil {
		s.soapFault(w, "Server", "The LogoutResponse could not be signed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	io.WriteString(w, saml.SOAPEnvelope(msg))
}

// soapFault answers with HTTP 500 and a SOAP 1.1 Fault.
func (s *Server) soapFault(w http.ResponseWriter, code, msg string) {
	noteRefusal(w, code, msg)
	s.log.Info("SOAP SLO: fault", "code", code, "msg", msg)
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	io.WriteString(w, saml.SOAPFault(code, msg))
}
