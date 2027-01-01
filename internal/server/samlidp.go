package server

import (
	"cmp"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	i := s.cfg.Issuer
	s.writeSAMLMetadata(w, r, i+"/saml/sso", i+"/saml/slo", i+"/saml/slo/soap")
}

// writeSAMLMetadata writes the IdP's metadata with the given endpoint
// locations.
func (s *Server) writeSAMLMetadata(w http.ResponseWriter, r *http.Request, sso, slo, soap string) {
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	if r.URL.Query().Has("download") {
		w.Header().Set("Content-Disposition", `attachment; filename="idp-metadata.xml"`)
	}
	keys := s.keys()
	var encCert []byte
	if s.cfg.SAML.PublishEncryptionKey {
		// The key that decrypts EncryptedIDs first: the current one.
		encCert = keys.current.certDER
	}
	w.Write([]byte(saml.IdPMetadataFull(s.samlIssuer, sso, slo, soap, encCert, keys.certificates()...)))
}

// RelayState limits. The SAML bindings specification (3.4.3, 3.5.3) says
// 80 bytes, but identity providers in use accept longer values and only log
// them (OpenSAML, SiteMinder), so IdPify does the same; it refuses values
// longer than a typical web server's request line, to bound what a stored
// request keeps.
const (
	specRelayState = 80
	maxRelayState  = 8192
)

// relayStateOK refuses a RelayState over maxRelayState with a 400 page
// titled title, and logs one over the specification's 80 bytes.
func (s *Server) relayStateOK(w http.ResponseWriter, r *http.Request, relay, title string) bool {
	if len(relay) > maxRelayState {
		s.renderError(w, r, http.StatusBadRequest, title, fmt.Sprintf(
			"The RelayState is %d bytes long; IdPify accepts at most %d (the SAML bindings specification allows 80). Send a short key and keep the rest in the app.",
			len(relay), maxRelayState))
		return false
	}
	if len(relay) > specRelayState {
		s.log.InfoContext(r.Context(), "SAML: RelayState longer than the 80 bytes the bindings specification allows; accepted, as other identity providers do", "bytes", len(relay))
	}
	return true
}

// handleSAMLSSO receives an AuthnRequest (HTTP-Redirect or HTTP-POST). It
// stores the request and redirects (GET) to /saml/resume: with SameSite=Lax
// cookies, a cross-site POST arrives without the session cookie, but the
// follow-up top-level GET carries it.
func (s *Server) handleSAMLSSO(w http.ResponseWriter, r *http.Request) {
	var (
		xmlData []byte
		err     error
		relay   string
	)
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		relay = q.Get("RelayState")
		xmlData, err = saml.DecodeRedirect(q.Get("SAMLRequest"))
	case http.MethodPost:
		relay = r.PostFormValue("RelayState")
		xmlData, err = saml.DecodePOST(r.PostFormValue("SAMLRequest"))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		s.renderError(w, r, 400, "Invalid SAML request", err.Error())
		return
	}
	if !s.relayStateOK(w, r, relay, "Invalid SAML request") {
		return
	}
	req, err := saml.ParseAuthnRequest(xmlData)
	if err != nil {
		s.renderError(w, r, 400, "Invalid SAML request", err.Error())
		return
	}
	sp, err := s.store.SP(req.Issuer)
	if err != nil {
		s.renderError(w, r, 400, "Unknown service provider",
			fmt.Sprintf("No service provider with entity ID %q is registered. Add it in the admin UI.", req.Issuer))
		return
	}

	// Request signature handling.
	cert, err := saml.ParseCertificate(sp.Certificate)
	if err != nil {
		s.renderError(w, r, 500, "SP certificate invalid", err.Error())
		return
	}
	if r.Method == http.MethodGet {
		signed, err := saml.VerifyRedirectSignature(r.URL.RawQuery, cert)
		if err != nil {
			s.renderError(w, r, 400, "Request signature invalid", err.Error())
			return
		}
		if !signed && sp.RequireSignedRequests {
			s.renderError(w, r, 400, "Unsigned request", "This service provider is configured to require signed AuthnRequests.")
			return
		}
	} else if ok := s.checkPOSTSignature(w, r, xmlData, cert, sp, "AuthnRequest"); !ok {
		return
	}

	acs := sp.ACSURLs[0]
	if req.AssertionConsumerServiceURL != "" {
		if !slices.Contains(sp.ACSURLs, req.AssertionConsumerServiceURL) {
			s.renderError(w, r, 400, "Invalid AssertionConsumerServiceURL",
				fmt.Sprintf("%q is not registered for %s. Registered: %s", req.AssertionConsumerServiceURL, sp.EntityID, strings.Join(sp.ACSURLs, ", ")))
			return
		}
		acs = req.AssertionConsumerServiceURL
	}
	if req.ProtocolBinding != "" && req.ProtocolBinding != saml.BindingPOST {
		s.renderError(w, r, 400, "Unsupported binding", "Only the HTTP-POST binding is supported for responses.")
		return
	}
	format := sp.NameIDFormat
	if req.NameIDPolicy != nil {
		switch req.NameIDPolicy.Format {
		case saml.NameIDEmail, saml.NameIDPersistent, saml.NameIDTransient:
			format = req.NameIDPolicy.Format
		}
	}
	p := &Pending{
		ID: store.RandomToken(24), Kind: "saml", AppName: displayName(sp.Name, sp.EntityID), Policy: sp.MFA,
		SPEntityID: sp.EntityID, ACSURL: acs, RequestID: req.ID, RelayState: relay, NameIDFormat: format,
		ForceAuthn: req.ForceAuthn, IsPassive: req.IsPassive,
		RequireMFA: sp.MFA == store.MFARequired || req.RequestsMFA(),
	}
	s.pending.put(p.ID, p, flowTTL)
	http.Redirect(w, r, "/saml/resume?req="+url.QueryEscape(p.ID), http.StatusSeeOther)
}

// handleSAMLIdPInit starts an unsolicited (IdP-initiated) login.
func (s *Server) handleSAMLIdPInit(w http.ResponseWriter, r *http.Request) {
	sp, err := s.store.SP(r.URL.Query().Get("sp"))
	if err != nil {
		s.renderError(w, r, 404, "Unknown service provider", "No such service provider.")
		return
	}
	if !s.relayStateOK(w, r, r.URL.Query().Get("RelayState"), "Invalid SAML request") {
		return
	}
	p := &Pending{
		ID: store.RandomToken(24), Kind: "saml", AppName: displayName(sp.Name, sp.EntityID), Policy: sp.MFA,
		SPEntityID: sp.EntityID, ACSURL: sp.ACSURLs[0], RelayState: r.URL.Query().Get("RelayState"),
		NameIDFormat: sp.NameIDFormat, RequireMFA: sp.MFA == store.MFARequired,
	}
	s.pending.put(p.ID, p, flowTTL)
	s.resumeSAML(w, r, p)
}

func (s *Server) handleSAMLResume(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pending.get(r.URL.Query().Get("req"))
	if !ok || p.Kind != "saml" {
		s.renderError(w, r, 400, "Login request expired", "The SAML request expired. Go back to the application and try again.")
		return
	}
	s.resumeSAML(w, r, p)
}

func (s *Server) resumeSAML(w http.ResponseWriter, r *http.Request, p *Pending) {
	p = s.withCurrentMFA(p)
	sess, user := s.currentSession(r)
	needLogin := sess == nil || (p.ForceAuthn && p.FreshSession != sess.ID)
	needStepUp := !needLogin && !hasMFA(sess.AMR) && (p.RequireMFA || user.MFA == store.MFARequired)
	if p.IsPassive && (needLogin || needStepUp) {
		s.pending.del(p.ID)
		s.samlError(w, r, p, saml.StatusResponder, saml.StatusNoPassive, "Passive authentication is not possible without an existing session.")
		return
	}
	switch {
	case needLogin:
		s.startFlow(w, r, p, "", nil)
	case needStepUp:
		s.startFlow(w, r, p, "", sess)
	default:
		s.pending.del(p.ID)
		s.sendSAMLResponse(w, r, p, sess, user)
	}
}

// acsRegistered reports whether the stored request's service provider
// still exists and still has its ACS URL, and otherwise answers with the
// 400 page: a request stored before the URL was removed must not send
// anything to it (the check at /saml/sso is not enough now).
func (s *Server) acsRegistered(w http.ResponseWriter, r *http.Request, p *Pending) (*store.ServiceProvider, bool) {
	sp, err := s.store.SP(p.SPEntityID)
	if err != nil {
		s.pending.del(p.ID)
		s.renderError(w, r, 400, "Unknown service provider", "The service provider was removed during sign-in.")
		return nil, false
	}
	if !slices.Contains(sp.ACSURLs, p.ACSURL) {
		s.pending.del(p.ID)
		s.renderError(w, r, 400, "Invalid ACS URL",
			fmt.Sprintf("The assertion consumer service URL %q is no longer registered for service provider %q. Go back to the application and start again.", p.ACSURL, p.SPEntityID))
		return nil, false
	}
	return sp, true
}

func (s *Server) sendSAMLResponse(w http.ResponseWriter, r *http.Request, p *Pending, sess *Session, u *store.User) {
	sp, ok := s.acsRegistered(w, r, p)
	if !ok {
		return
	}
	xmlStr, nameID, err := s.buildSAMLResponse(sp, u, samlAnswer{ACSURL: p.ACSURL, RequestID: p.RequestID,
		NameIDFormat: p.NameIDFormat, SessionIndex: sess.SAMLIndex, AuthTime: sess.AuthTime, AMR: sess.AMR})
	if err != nil {
		var ee encryptionError
		if errors.As(err, &ee) {
			s.renderError(w, r, 500, "Can't encrypt for this service provider", ee.err.Error())
		} else {
			s.renderError(w, r, 500, "Could not build SAML response", err.Error())
		}
		return
	}
	s.addApp(sess, "saml:"+sp.EntityID)
	s.addSAMLParticipant(sess, SAMLParticipant{EntityID: sp.EntityID, NameID: nameID, Format: p.NameIDFormat})
	s.postToSP(w, p.ACSURL, xmlStr, p.RelayState)
}

// samlAnswer is what a SAML Response answers: where it goes, the request
// it answers (empty for IdP-initiated), and the sign-in it reports.
type samlAnswer struct {
	ACSURL, RequestID, NameIDFormat, SessionIndex string
	AuthTime                                      time.Time
	AMR                                           []string
}

// encryptionError is a service provider's encryption settings that cannot
// be used.
type encryptionError struct{ err error }

func (e encryptionError) Error() string { return e.err.Error() }

// buildSAMLResponse builds the signed (and, as the SP asks, encrypted)
// Response for the user, with the SP's settings and fault, and returns it
// with the NameID it names the user by. Every SAML Response for a sign-in
// is built here: SSO and the test API.
func (s *Server) buildSAMLResponse(sp *store.ServiceProvider, u *store.User, a samlAnswer) (xml, nameID string, err error) {
	nameID = u.Email
	switch a.NameIDFormat {
	case saml.NameIDPersistent:
		nameID = u.ID
	case saml.NameIDTransient:
		nameID = saml.NewID()
	case saml.NameIDUnspecified:
		nameID = u.Username
	default:
		if nameID == "" {
			nameID = u.Username
		}
	}
	attrs := []saml.Attribute{
		{Name: "username", Values: []string{u.Username}},
		{Name: "uid", Values: []string{u.ID}},
	}
	if u.Email != "" {
		attrs = append(attrs, saml.Attribute{Name: "email", Values: []string{u.Email}})
	}
	if u.Name != "" {
		attrs = append(attrs, saml.Attribute{Name: "name", Values: []string{u.Name}})
	}
	if len(u.Groups) > 0 {
		attrs = append(attrs, saml.Attribute{Name: "groups", Values: u.Groups})
	}
	keys := make([]string, 0, len(u.Claims))
	for k := range u.Claims {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		var vals []string
		switch v := u.Claims[k].(type) {
		case []any:
			for _, e := range v {
				vals = append(vals, fmt.Sprint(e))
			}
		default:
			vals = []string{fmt.Sprint(v)}
		}
		attrs = append(attrs, saml.Attribute{Name: k, Values: vals})
	}
	attrs = append(attrs, saml.Attribute{Name: "amr", Values: a.AMR})
	attrs = append(attrs, s.profileSAMLAttrs(u)...)
	ctx := saml.ACPasswordProtected
	if hasMFA(a.AMR) {
		ctx = saml.ACRefedsMFA
	}
	enc, err := spEncryption(sp)
	if err != nil {
		return "", "", encryptionError{err}
	}
	params := saml.ResponseParams{
		Issuer: s.samlIssuer, Destination: a.ACSURL, Audience: sp.EntityID, InResponseTo: a.RequestID,
		NameID: nameID, NameIDFormat: a.NameIDFormat, SessionIndex: a.SessionIndex, AuthnInstant: a.AuthTime,
		AuthnContext: ctx, Attributes: attrs, SignAssertion: true, SignResponse: sp.SignResponse, Fault: sp.Fault,
		Now:      s.now(),
		Lifetime: 5 * time.Minute,
	}
	if sp.EncryptAssertions {
		params.Encrypt = enc
	}
	if sp.EncryptNameID {
		params.EncryptNameID = enc
	}
	if sp.EncryptAttributes {
		params.EncryptAttributes = enc
	}
	ks := s.keys()
	xml, err = saml.BuildResponse(params, ks.current.key, ks.current.certDER)
	return xml, nameID, err
}

func (s *Server) samlError(w http.ResponseWriter, r *http.Request, p *Pending, top, second, msg string) {
	if _, ok := s.acsRegistered(w, r, p); !ok {
		return
	}
	noteClient(r, p.SPEntityID)
	noteRefusal(w, cmp.Or(second, top), msg)
	xmlStr := saml.BuildErrorResponse(s.samlIssuer, p.ACSURL, p.RequestID, top, second, msg, s.now())
	s.postToSP(w, p.ACSURL, xmlStr, p.RelayState)
}

func (s *Server) postToSP(w http.ResponseWriter, acs, xmlStr, relay string) {
	s.postMessage(w, acs, "SAMLResponse", xmlStr, relay)
}

// postMessage delivers a SAML message with the HTTP-POST binding.
func (s *Server) postMessage(w http.ResponseWriter, acs, param, xmlStr, relay string) {
	fields := map[string]string{param: base64.StdEncoding.EncodeToString([]byte(xmlStr))}
	if relay != "" {
		fields["RelayState"] = relay
	}
	s.render(w, 200, "form_post", page{Title: "Continuing…", D: map[string]any{"Action": acs, "Fields": fields}})
}

// checkPOSTSignature verifies the enveloped XML signature on a message that
// arrived with the HTTP-POST binding. It renders an error and returns false
// when the message must be rejected.
func (s *Server) checkPOSTSignature(w http.ResponseWriter, r *http.Request, xmlData []byte, cert *x509.Certificate, sp *store.ServiceProvider, what string) bool {
	err := saml.VerifyXMLSignature(xmlData, cert)
	switch {
	case errors.Is(err, saml.ErrNotSigned):
		if sp.RequireSignedRequests {
			s.renderError(w, r, 400, "Unsigned "+what, "This service provider is configured to require signed requests.")
			return false
		}
	case err != nil:
		s.log.InfoContext(r.Context(), "rejected signature", "sp", sp.EntityID, "message", what, "err", err)
		s.renderError(w, r, 400, what+" signature invalid", err.Error())
		return false
	default:
		s.log.InfoContext(r.Context(), "verified XML signature", "sp", sp.EntityID, "message", what)
	}
	return true
}
