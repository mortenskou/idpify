package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/mtls"
	"github.com/mortenskou/idpify/internal/store"
)

// Mutual TLS (RFC 8705): client authentication with a TLS certificate and
// access tokens bound to it.

// TLSConfig is the server's TLS configuration without its certificate:
// TLS 1.2 or later, and with tls.client_certificates a request for a
// client certificate that the client may decline. Certificates are
// checked per request, where the client is known (authenticateClient),
// never in the handshake: a self-signed one has no CA to check.
func TLSConfig(cfg *config.Config) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.TLS.ClientCertificates {
		c.ClientAuth = tls.RequestClientCert
	}
	return c
}

// loadClientCAs reads tls.client_ca: nil without the setting, an error
// naming it when the file cannot be read or holds no certificate.
func loadClientCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tls.client_ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("tls.client_ca: the file holds no PEM certificate")
	}
	return pool, nil
}

// peerCert is the request's TLS client certificate, or nil.
func peerCert(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

// authenticateCertificate authenticates a client with an mTLS method by
// the request's certificate (RFC 8705 section 2). secret reports that a
// client secret was sent too, which is refused.
func (s *Server) authenticateCertificate(r *http.Request, c *store.Client, secret bool) (*store.Client, *oauthError) {
	fail := func(desc string) (*store.Client, *oauthError) {
		return nil, &oauthError{http.StatusUnauthorized, "invalid_client", desc}
	}
	if !s.prof.mtls && s.onProviderSurface(r) {
		return fail(s.prof.label + " does not offer TLS client certificate authentication (" + c.AuthMethod + ") here; use IdPify's own token endpoint")
	}
	if secret {
		return fail("this client authenticates with its TLS client certificate (" + c.AuthMethod + "); send no client secret")
	}
	cert := peerCert(r)
	if cert == nil {
		return fail("this client authenticates with its TLS client certificate (" + c.AuthMethod + "), and the connection has none; present the certificate in the TLS handshake")
	}
	switch c.AuthMethod {
	case config.AuthTLSClient:
		if s.clientCAs == nil {
			return fail("no CA is trusted for client certificates; set tls.client_ca")
		}
		inter := x509.NewCertPool()
		for _, ic := range r.TLS.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		_, err := cert.Verify(x509.VerifyOptions{Roots: s.clientCAs, Intermediates: inter, CurrentTime: s.now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		var invalid x509.CertificateInvalidError
		switch {
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			return fail("the client certificate has expired or is not valid yet")
		case err != nil:
			return fail("the client certificate does not chain to a trusted CA (tls.client_ca), or may not be used for client authentication")
		}
		if sub := c.TLSSubject; sub == nil || !certMatches(cert, sub) {
			want := "subject"
			if sub != nil {
				want = config.SubjectSetting(sub.Kind) + " " + sub.Value
			}
			return fail("the client certificate does not match the client's registered " + want)
		}
	case config.AuthSelfSignedTLSClient:
		// The certificate itself is registered: byte for byte the first
		// x5c certificate of one of the client's keys. No chain and no
		// validity period are checked (RFC 8705 section 2.2).
		found := false
		_, ferr := s.clientKeys(r.Context(), c, func(ks jose.ClientKeys) bool {
			found = ks.HasCertificate(cert.Raw)
			return found
		})
		if !found {
			if ferr != "" {
				return fail(ferr)
			}
			return fail("the client certificate is not one of the client's registered certificates (x5c in its jwks or at its jwks_uri)")
		}
	default:
		return fail("unknown authentication method " + c.AuthMethod)
	}
	return c, nil
}

// certMatches reports whether a certificate matches a tls_client_auth
// client's registered subject.
func certMatches(cert *x509.Certificate, sub *store.TLSSubject) bool {
	if sub.Kind == config.SubjectDN {
		dn, err := mtls.ParseDN(sub.Value)
		return err == nil && mtls.SubjectMatches(cert, dn)
	}
	return mtls.SANMatches(cert, strings.TrimPrefix(sub.Kind, "san_"), sub.Value)
}

// certBinding returns the x5t#S256 a token request binds the client's
// access tokens to: the request certificate's thumbprint for a client
// with certificate-bound tokens, which must present one; "" otherwise.
func (s *Server) certBinding(r *http.Request, c *store.Client) (string, *oauthError) {
	if !c.CertBoundTokens {
		return "", nil
	}
	if !s.prof.mtls && s.onProviderSurface(r) {
		return "", &oauthError{http.StatusBadRequest, "invalid_request", s.prof.label + " does not offer certificate-bound access tokens here, and this client requires them; use IdPify's own token endpoint"}
	}
	cert := peerCert(r)
	if cert == nil {
		return "", &oauthError{http.StatusBadRequest, "invalid_request", errCertMissing}
	}
	return mtls.Thumbprint(cert), nil
}

// errCertMissing is IdPify's wording of refusalCertMissing.
const errCertMissing = "this client requires certificate-bound access tokens (tls_client_certificate_bound_access_tokens): present its TLS client certificate"

// cnfOf is an access token's cnf for a DPoP key thumbprint and a
// certificate thumbprint, each "" when absent; nil without either.
func cnfOf(jkt, x5t string) map[string]any {
	if jkt == "" && x5t == "" {
		return nil
	}
	cnf := map[string]any{}
	if jkt != "" {
		cnf["jkt"] = jkt
	}
	if x5t != "" {
		cnf["x5t#S256"] = x5t
	}
	return cnf
}
