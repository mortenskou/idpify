package server

// The test API's SAML responses: POST /test/saml/response answers with the
// Response the IdP would send a service provider for a user, built by
// buildSAMLResponse like a real SSO answer, without a browser or a
// session. The SAML counterpart of /test/token.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode"

	"github.com/mortenskou/idpify/internal/saml"
	"github.com/mortenskou/idpify/internal/store"
)

// maxSessionIndex is the longest session_index accepted.
const maxSessionIndex = 256

func (s *Server) handleTestSAMLResponse(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EntityID     string   `json:"entity_id"`
		Username     string   `json:"username"`
		ACSURL       string   `json:"acs_url"`
		InResponseTo string   `json:"in_response_to"`
		RelayState   string   `json:"relay_state"`
		AMR          []string `json:"amr"`
		SessionIndex string   `json:"session_index"`
	}
	refuse := func(status int, msg string) {
		tokenError(w, oauthError{status, "invalid_request", msg})
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		refuse(400, "body must be a JSON object with entity_id, username and optionally acs_url, in_response_to, relay_state, amr and session_index: "+err.Error())
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		refuse(400, "unexpected content after the JSON object")
		return
	}
	amr, msg := testAMR(req.AMR)
	if msg != "" {
		refuse(400, msg)
		return
	}
	if len(req.InResponseTo) > saml.MaxRequestID {
		refuse(400, fmt.Sprintf("in_response_to is longer than %d bytes", saml.MaxRequestID))
		return
	}
	if len(req.RelayState) > maxRelayState {
		refuse(400, fmt.Sprintf("relay_state is longer than %d bytes", maxRelayState))
		return
	}
	if req.SessionIndex == "" {
		req.SessionIndex = "_" + store.NewID()
	} else if len(req.SessionIndex) > maxSessionIndex || strings.ContainsFunc(req.SessionIndex, unicode.IsControl) {
		refuse(400, fmt.Sprintf("session_index must be 1 to %d characters without control characters", maxSessionIndex))
		return
	}
	sp, err := s.store.SP(req.EntityID)
	if err != nil {
		refuse(404, fmt.Sprintf("no service provider %q", req.EntityID))
		return
	}
	noteClient(r, sp.EntityID)
	if req.ACSURL == "" {
		req.ACSURL = sp.ACSURLs[0]
	} else if !slices.Contains(sp.ACSURLs, req.ACSURL) {
		refuse(400, fmt.Sprintf("acs_url %q is not one of the service provider's ACS URLs", req.ACSURL))
		return
	}
	u, err := s.store.UserByUsername(req.Username)
	if err != nil {
		refuse(404, fmt.Sprintf("no user %q", req.Username))
		return
	}
	if u.Disabled {
		refuse(400, "this account is disabled")
		return
	}
	xml, nameID, err := s.buildSAMLResponse(sp, u, samlAnswer{ACSURL: req.ACSURL, RequestID: req.InResponseTo,
		NameIDFormat: sp.NameIDFormat, SessionIndex: req.SessionIndex, AuthTime: s.now(), AMR: withMFA(amr)})
	if err != nil {
		tokenError(w, oauthError{500, "server_error", "the response could not be built: " + err.Error()})
		return
	}
	out := map[string]string{"saml_response": base64.StdEncoding.EncodeToString([]byte(xml)), "acs_url": req.ACSURL,
		"session_index": req.SessionIndex, "name_id": nameID}
	if req.RelayState != "" {
		out["relay_state"] = req.RelayState
	}
	writeJSON(w, http.StatusOK, out)
}
