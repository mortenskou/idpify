package server

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// DPoP (RFC 9449): a client proves with a signed JWT in the DPoP header
// that it holds a key, and its access token is bound to that key by the
// key's thumbprint in cnf.jkt. The JWT itself is checked by
// jose.VerifyDPoPProof; the claims that depend on the request are checked
// here, once for the token endpoint, /par and userinfo.

const (
	// dpopWindow is how far a proof's iat may be from now, either way.
	dpopWindow = 60 * time.Second
	// dpopJTITTL is how long a used proof jti is remembered: longer than
	// the window, so a replay inside it is always caught.
	dpopJTITTL = 2 * time.Minute
	// dpopNonceTTL is how long an issued nonce is accepted.
	dpopNonceTTL = 5 * time.Minute
)

// dpopAlgs are the proof algorithms, as WWW-Authenticate lists them.
var dpopAlgs = strings.Join(jose.ClientAlgs, " ")

// dpopError is a refused proof: invalid_dpop_proof with what failed.
func dpopError(desc string) *oauthError {
	return &oauthError{400, "invalid_dpop_proof", "DPoP proof: " + desc}
}

// checkDPoP checks the request's DPoP proof, if it has one, and returns the
// proof key's thumbprint ("" without a proof). at is the access token the
// proof must carry the hash of (userinfo), or "". When client is set and
// requires nonces, the proof must carry one the server issued; a new one
// goes in the DPoP-Nonce header of a use_dpop_nonce answer and of a
// success. The proof's jti is recorded only when everything else checks
// out, so a proof that fails cannot use up a jti.
func (s *Server) checkDPoP(w http.ResponseWriter, r *http.Request, client *store.Client, at string) (string, *oauthError) {
	proofs := r.Header.Values("DPoP")
	switch len(proofs) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", dpopError(fmt.Sprintf("send one DPoP header, not %d", len(proofs)))
	}
	p, err := jose.VerifyDPoPProof(proofs[0])
	if err != nil {
		return "", dpopError(err.Error())
	}
	if client != nil && client.IsFAPI() && !slices.Contains(config.FAPIAlgs, p.Alg) {
		return "", dpopError("a FAPI 2.0 client's DPoP proofs must be signed with PS256, ES256 or EdDSA, not " + p.Alg)
	}
	if htm, _ := p.Claims["htm"].(string); htm != r.Method {
		return "", dpopError(fmt.Sprintf("htm must be %s, the method of this request", r.Method))
	}
	want := s.cfg.Issuer + r.URL.Path
	if htu, _ := p.Claims["htu"].(string); !sameHTU(htu, want) {
		return "", dpopError(fmt.Sprintf("htu must be %s, the URL of this request (query and fragment are ignored)", want))
	}
	iat, ok := jose.NumericClaim(p.Claims, "iat")
	if !ok {
		return "", dpopError("the proof needs iat, the time it was made")
	}
	if d := s.realNow().Sub(time.Unix(iat, 0)); d > dpopWindow || d < -dpopWindow {
		return "", dpopError(fmt.Sprintf("iat must be within %d seconds of the server's time (%d); make a new proof for each request",
			int(dpopWindow/time.Second), s.realNow().Unix()))
	}
	jti, _ := p.Claims["jti"].(string)
	if jti == "" {
		return "", dpopError("the proof needs a jti, a unique ID")
	}
	if at != "" {
		ath, _ := p.Claims["ath"].(string)
		sum := sha256.Sum256([]byte(at))
		switch {
		case ath == "":
			return "", dpopError("the proof needs ath, the base64url SHA-256 hash of the access token")
		case ath != base64.RawURLEncoding.EncodeToString(sum[:]):
			return "", dpopError("ath is not the hash of this access token")
		}
	}
	needNonce := client != nil && client.DPoPNonce
	if needNonce {
		nonce, _ := p.Claims["nonce"].(string)
		if _, ok := s.dpopNonces.get(nonce); nonce == "" || !ok {
			w.Header().Set("DPoP-Nonce", s.newDPoPNonce())
			desc := "this client must put the server's nonce in its proofs: make a new proof with nonce set to the DPoP-Nonce header of this answer"
			if nonce != "" {
				desc = "the proof's nonce was not issued by this server or has expired; make a new proof with nonce set to the DPoP-Nonce header of this answer"
			}
			return "", &oauthError{400, "use_dpop_nonce", desc}
		}
	}
	if !s.dpopJTIs.putNew(p.JKT+"\x00"+jti, struct{}{}, dpopJTITTL) {
		return "", dpopError("this proof (jti " + jti + ") was already used; make a new proof for each request")
	}
	if needNonce {
		w.Header().Set("DPoP-Nonce", s.newDPoPNonce())
	}
	return p.JKT, nil
}

// newDPoPNonce issues a nonce, accepted for five minutes by every client
// that requires them. Nonces are not single use (RFC 9449 lets the server
// choose), which keeps a retrying client simple.
func (s *Server) newDPoPNonce() string {
	n := store.RandomToken(16)
	s.dpopNonces.put(n, struct{}{}, dpopNonceTTL)
	return n
}

// sameHTU compares a proof's htu with the URL of the request as RFC 9449
// section 4.3 asks: scheme and host in any letter case, a default port the
// same as none, and the query and fragment of htu ignored.
func sameHTU(htu, want string) bool {
	a, err1 := url.Parse(htu)
	b, err2 := url.Parse(want)
	if err1 != nil || err2 != nil || a.Opaque != "" || a.User != nil {
		return false
	}
	norm := func(u *url.URL) string {
		scheme, host := strings.ToLower(u.Scheme), strings.ToLower(u.Host)
		if p := u.Port(); (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
			host = strings.ToLower(u.Hostname())
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
		}
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		return scheme + "://" + host + path
	}
	return norm(a) == norm(b)
}

// validJKT reports whether v looks like a SHA-256 JWK thumbprint: 43
// base64url characters.
func validJKT(v string) bool {
	if len(v) != 43 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// otherJKT is jkt with its last character changed, for the dpop_wrong_jkt
// fault: still 43 characters of canonical base64url (the last character of
// a 32-byte value carries two zero bits, as A and E do), so it looks real.
func otherJKT(jkt string) string {
	c := "A"
	if strings.HasSuffix(jkt, "A") {
		c = "E"
	}
	return jkt[:len(jkt)-1] + c
}
