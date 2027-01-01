package server

import (
	"maps"
	"net/http"
	"net/url"
	"time"

	"github.com/mortenskou/idpify/internal/store"
)

// Pushed authorization requests (PAR, RFC 9126): a client posts its
// authorization request to /par and starts the browser flow with the
// request_uri it gets back.

const (
	// pushedTTL is how long a pushed request_uri can be used.
	pushedTTL = 60 * time.Second
	// requestURIPrefix starts every request_uri /par issues.
	requestURIPrefix = "urn:ietf:params:oauth:request_uri:"
)

// pushedRequest is an authorization request pushed to /par, kept under
// its request_uri until it is used or expires.
type pushedRequest struct {
	ClientID string
	// Params are the request's parameters, those of its request object
	// when it carried one (SignedObject).
	Params       url.Values
	SignedObject bool
}

// handlePAR is the pushed authorization request endpoint. The client
// authenticates as at the token endpoint, and the request is checked as
// the authorization endpoint checks it.
func (s *Server) handlePAR(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, oauthError{400, "invalid_request", err.Error()})
		return
	}
	client, oerr := s.authenticateClient(r)
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	s.corsClient(r, client)
	if client.IsFAPI() && s.onProviderSurface(r) {
		tokenError(w, oauthError{400, "unauthorized_client", s.errFAPIProvider()})
		return
	}
	// A DPoP proof on the push binds the code to its key (RFC 9449
	// section 10.1), as dpop_jkt does.
	jkt, oerr := s.checkDPoP(w, r, nil, "")
	if oerr != nil {
		tokenError(w, *oerr)
		return
	}
	q := maps.Clone(r.PostForm)
	if id := q.Get("client_id"); id != "" && id != client.ID {
		tokenError(w, oauthError{400, "invalid_request", "client_id does not match the authenticated client " + client.ID})
		return
	}
	if client.FAPIMessageSigning() && !q.Has("request") {
		tokenError(w, oauthError{400, "invalid_request_object", "FAPI 2.0 Message Signing: push the authorization request as a signed request object in request"})
		return
	}
	// RFC 9126 section 2.1: a pushed request cannot point at another.
	if q.Has("request_uri") {
		tokenError(w, oauthError{400, "invalid_request", "request_uri cannot be pushed; send the parameters, or a signed request object in request"})
		return
	}
	for _, name := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		q.Del(name)
	}
	q.Set("client_id", client.ID)
	_, params, aerr := s.validateAuthorization(r.Context(), q, authzSource{par: true})
	if aerr != nil {
		// Errors that would be a page at the authorization endpoint (the
		// redirect URI) are invalid_request here.
		code := aerr.code
		if aerr.page {
			code = "invalid_request"
		}
		tokenError(w, oauthError{400, code, aerr.desc})
		return
	}
	if jkt != "" {
		if params.Has("dpop_jkt") && params.Get("dpop_jkt") != jkt {
			tokenError(w, *dpopError("dpop_jkt names another key than the one that signed the proof; send one key"))
			return
		}
		params = maps.Clone(params)
		params.Set("dpop_jkt", jkt)
	}
	uri := requestURIPrefix + store.RandomToken(32)
	s.pushed.put(uri, &pushedRequest{ClientID: client.ID, Params: params, SignedObject: q.Has("request")}, pushedTTL)
	writeJSON(w, http.StatusCreated, map[string]any{"request_uri": uri, "expires_in": int(pushedTTL / time.Second)})
}
