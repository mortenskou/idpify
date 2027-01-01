package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"

	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Encrypted ID tokens and signed userinfo (OpenID Connect Core 5.3.2 and
// 10.2, Registration 2): per client, at IdPify's own paths only.

// encOr is the client's content encryption, A128CBC-HS256 when unset.
func encOr(enc string) string {
	if enc == "" {
		return jose.EncA128CBCHS256
	}
	return enc
}

// encryptIDToken encrypts a signed ID token to the client's key with use
// enc when the client asks for it (a nested JWT, cty JWT), and applies the
// encryption faults. A key set that cannot be fetched or has no such key
// is a server_error: nothing is issued.
func (s *Server) encryptIDToken(ctx context.Context, c *store.Client, idToken string) (string, *oauthError) {
	if c.IDTokenEncAlg == "" || c.Fault == faultIDTokenUnencrypted {
		return idToken, nil
	}
	ks, msg := s.clientKeys(ctx, c, func(ks jose.ClientKeys) bool {
		_, _, ok := ks.EncryptionKey()
		return ok
	})
	if msg != "" {
		return "", &oauthError{500, "server_error", msg}
	}
	kid, key, ok := ks.EncryptionKey()
	if !ok {
		return "", &oauthError{500, "server_error", "the client's key set has no RSA key with use enc to encrypt the ID token to; add one, or turn off ID token encryption"}
	}
	if c.Fault == faultIDTokenWrongKey {
		other, err := rsa.GenerateKey(rand.Reader, key.N.BitLen())
		if err != nil {
			return "", &oauthError{500, "server_error", err.Error()}
		}
		key = &other.PublicKey
	}
	out, err := jose.EncryptJWE([]byte(idToken), key, kid, c.IDTokenEncAlg, encOr(c.IDTokenEncEnc), "JWT")
	if err != nil {
		return "", &oauthError{500, "server_error", err.Error()}
	}
	return out, nil
}

// writeUserinfo answers userinfo: JSON, or for a client with
// userinfo_signed_response_alg (and not at a provider's path) a JWT signed
// with it, with iss and aud added.
func (s *Server) writeUserinfo(w http.ResponseWriter, r *http.Request, c *store.Client, out map[string]any) {
	if c == nil || c.UserinfoAlg == "" || c.Fault == faultUserinfoUnsigned || s.onProviderSurface(r) {
		writeJSON(w, 200, out)
		return
	}
	out["iss"], out["aud"] = s.oidcIssuer, c.ID
	tok, err := s.keys().set.SignAlg(c.UserinfoAlg, out, "JWT")
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "server_error", "error_description": err.Error()})
		return
	}
	if c.Fault == faultUserinfoBadSig {
		tok = jose.Tamper(tok)
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	w.Write([]byte(tok))
}
