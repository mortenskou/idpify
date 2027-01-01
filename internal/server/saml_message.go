package server

import (
	"bytes"
	"encoding/xml"
	"mime"
	"net/http"

	"github.com/mortenskou/idpify/internal/saml"
)

// samlByMessage is a provider's one SAML endpoint (Keycloak's realm
// endpoint, AD FS's /adfs/ls/): a SOAP envelope goes to
// the SOAP logout, a SAMLResponse to Single Logout, and a SAMLRequest to
// Single Logout or SSO by its root element. The handlers read the message
// again and do every check, signatures included, as at IdPify's own paths.
func (s *Server) samlByMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "text/xml" {
			s.handleSAMLSLOSOAP(w, r)
			return
		}
	}
	var msg, req string
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		msg, req = q.Get("SAMLResponse"), q.Get("SAMLRequest")
	case http.MethodPost:
		msg, req = r.PostFormValue("SAMLResponse"), r.PostFormValue("SAMLRequest")
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case msg != "":
		s.handleSAMLSLO(w, r)
	case req != "" && samlRoot(r.Method, req) == "LogoutRequest":
		s.handleSAMLSLO(w, r)
	default:
		s.handleSAMLSSO(w, r)
	}
}

// samlRoot is the local name of a SAML message's root element, "" when it
// cannot be read (SSO then refuses it with its own error).
func samlRoot(method, v string) string {
	var data []byte
	var err error
	if method == http.MethodGet {
		data, err = saml.DecodeRedirect(v)
	} else {
		data, err = saml.DecodePOST(v)
	}
	if err != nil {
		return ""
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		t, err := d.RawToken()
		if err != nil {
			return ""
		}
		switch t := t.(type) {
		case xml.StartElement:
			return t.Name.Local
		case xml.Directive:
			return "" // a DTD: SSO's parser refuses it
		}
	}
}

// keycloakDescriptor is the realm's SAML metadata, with the realm's SAML
// endpoint for SSO, Single Logout and SOAP logout.
func (s *Server) keycloakDescriptor(w http.ResponseWriter, r *http.Request) {
	p := s.oidcIssuer + "/protocol/saml"
	s.writeSAMLMetadata(w, r, p, p, p)
}
