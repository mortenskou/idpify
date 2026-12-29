package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/mtls"
	"github.com/mortenskou/idpify/internal/store"
)

// Mutual TLS (openspec change mtls-client-auth).

// testCA is a CA for client certificates, its certificate in a PEM file
// for tls.client_ca.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	path string
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, path: path}
}

// leaf issues a client certificate for CN=svc,O=Example, valid for a day,
// which edit may change.
func (ca *testCA) leaf(t *testing.T, edit func(*x509.Certificate)) *tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "svc", Organization: []string{"Example"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if edit != nil {
		edit(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// selfSignedClientCert makes a self-signed client certificate.
func selfSignedClientCert(t *testing.T, cn string) *tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// certJWKS is a JWK set with the certificate's EC key and the
// certificate in x5c.
func certJWKS(c *tls.Certificate) json.RawMessage {
	pub := c.PrivateKey.(*ecdsa.PrivateKey).PublicKey
	raw, _ := pub.Bytes()
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "cert",
		"x": base64.RawURLEncoding.EncodeToString(raw[1:33]), "y": base64.RawURLEncoding.EncodeToString(raw[33:]),
		"x5c": []string{base64.StdEncoding.EncodeToString(c.Certificate[0])}}}})
	return b
}

// thumb is a certificate's x5t#S256.
func thumb(c *tls.Certificate) string {
	return mtls.Thumbprint(c.Leaf)
}

// newMTLSEnv is a test server over TLS that asks for client
// certificates and trusts ca for tls_client_auth.
func newMTLSEnv(t *testing.T, ca *testCA, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvServing(t, true, fmt.Sprintf(`"tls": {"self_signed": true, "client_certificates": true, "client_ca": %q},`, ca.path),
		mutate, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// certClient is an HTTP client that trusts the test server and presents
// c (none when nil), on connections of its own.
func (e *env) certClient(c *tls.Certificate) *http.Client {
	tr := e.ts.Client().Transport.(*http.Transport).Clone()
	if c != nil {
		tr.TLSClientConfig.Certificates = []tls.Certificate{*c}
	}
	return &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// certPost posts a form with certificate c and, when user is set, HTTP
// Basic authentication.
func (e *env) certPost(c *tls.Certificate, path string, form url.Values, user, pass string) (int, map[string]any) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	res, err := e.certClient(c).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out := map[string]any{}
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// certUserinfo calls userinfo with a bearer token over a connection with
// certificate c.
func (e *env) certUserinfo(c *tls.Certificate, tok string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := e.certClient(c).Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

// clientCredentials asks for an app token as client id with certificate c.
func (e *env) clientCredentials(c *tls.Certificate, id string) (int, map[string]any) {
	e.t.Helper()
	return e.certPost(c, "/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {id}}, "", "")
}

func wantInvalidClient(t *testing.T, what string, st int, out map[string]any, desc string) {
	t.Helper()
	d, _ := out["error_description"].(string)
	if st != 401 || out["error"] != "invalid_client" || !strings.Contains(d, desc) {
		t.Errorf("%s: %d %v, want 401 invalid_client mentioning %q", what, st, out, desc)
	}
}

func mtlsClient(id, kind, value string) config.ClientSeed {
	c := config.ClientSeed{ClientID: id, TokenEndpointAuthMethod: config.AuthTLSClient}
	switch kind {
	case config.SubjectDN:
		c.TLSClientAuthSubjectDN = value
	case config.SANDNS:
		c.TLSClientAuthSANDNS = value
	}
	return c
}

func TestMTLSClientAuth(t *testing.T) {
	t.Parallel()
	ca, other := newTestCA(t, "CA1"), newTestCA(t, "CA2")
	e := newMTLSEnv(t, ca, func(c *config.Config) {
		c.Clients = append(c.Clients,
			mtlsClient("svc", config.SubjectDN, "CN=svc,O=Example"),
			mtlsClient("svc2", config.SubjectDN, "cn=svc, o=Example"),
			mtlsClient("svc3", config.SubjectDN, "O=Example,CN=svc"),
			mtlsClient("svc4", config.SANDNS, "svc.example.test"))
	})
	cert := ca.leaf(t, nil)

	// Spec: oauth-clients / Certificate from the trusted CA
	st, tok := e.clientCredentials(cert, "svc")
	if st != 200 || tok["access_token"] == nil {
		t.Fatalf("trusted certificate: %d %v", st, tok)
	}
	if c := e.idClaims(tok["access_token"].(string)); c["client_id"] != "svc" {
		t.Errorf("token client %v", c["client_id"])
	}

	// Spec: oauth-clients / Certificate from another CA
	st, out := e.clientCredentials(other.leaf(t, nil), "svc")
	wantInvalidClient(t, "another CA", st, out, "trusted")

	// Spec: oauth-clients / Certificate for another subject
	st, out = e.clientCredentials(ca.leaf(t, func(c *x509.Certificate) { c.Subject.CommonName = "other" }), "svc")
	wantInvalidClient(t, "another subject", st, out, "CN=svc,O=Example")

	// Spec: oauth-clients / No certificate presented
	st, out = e.clientCredentials(nil, "svc")
	wantInvalidClient(t, "no certificate", st, out, "certificate")

	// Spec: oauth-clients / Certificate with a secret
	st, out = e.certPost(cert, "/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"x"}}, "", "")
	wantInvalidClient(t, "certificate and form secret", st, out, "secret")
	st, out = e.certPost(cert, "/token", url.Values{"grant_type": {"client_credentials"}}, "svc", "x")
	wantInvalidClient(t, "certificate and Basic secret", st, out, "secret")

	// Spec: oauth-clients / Introspection with a certificate
	st, out = e.certPost(cert, "/introspect", url.Values{"token": {tok["access_token"].(string)}, "client_id": {"svc"}}, "", "")
	if st != 200 || out["active"] != true {
		t.Errorf("introspection: %d %v", st, out)
	}

	// Spec: oauth-clients / Distinguished name written differently
	if st, out := e.clientCredentials(cert, "svc2"); st != 200 {
		t.Errorf("DN written differently: %d %v", st, out)
	}
	// Spec: oauth-clients / Names in another order
	st, out = e.clientCredentials(cert, "svc3")
	wantInvalidClient(t, "names in another order", st, out, "O=Example,CN=svc")

	// Spec: oauth-clients / Subject alternative name
	withSAN := ca.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"a.example.test", "svc.example.test"} })
	if st, out := e.clientCredentials(withSAN, "svc4"); st != 200 {
		t.Errorf("SAN match: %d %v", st, out)
	}
	st, out = e.clientCredentials(ca.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"a.example.test"} }), "svc4")
	wantInvalidClient(t, "SAN missing", st, out, "svc.example.test")

	// Spec: oauth-clients / Expired client certificate
	e.srv.clockOffset.Add(int64(48 * time.Hour))
	st, out = e.clientCredentials(cert, "svc")
	wantInvalidClient(t, "expired", st, out, "expired")
}

func TestMTLSSelfSigned(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	cert, fromURI := selfSignedClientCert(t, "dev"), selfSignedClientCert(t, "dev-uri")
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(certJWKS(fromURI))
	}))
	t.Cleanup(keys.Close)
	e := newMTLSEnv(t, ca, func(c *config.Config) {
		c.Clients = append(c.Clients,
			config.ClientSeed{ClientID: "dev", TokenEndpointAuthMethod: config.AuthSelfSignedTLSClient, JWKS: certJWKS(cert)},
			config.ClientSeed{ClientID: "devuri", TokenEndpointAuthMethod: config.AuthSelfSignedTLSClient, JWKSURI: keys.URL})
	})

	// Spec: oauth-clients / Registered self-signed certificate
	if st, out := e.clientCredentials(cert, "dev"); st != 200 {
		t.Errorf("registered certificate: %d %v", st, out)
	}
	// Spec: oauth-clients / Another self-signed certificate
	st, out := e.clientCredentials(selfSignedClientCert(t, "dev"), "dev")
	wantInvalidClient(t, "another self-signed certificate", st, out, "registered")
	// A certificate from the trusted CA is no registered certificate either.
	st, out = e.clientCredentials(ca.leaf(t, nil), "dev")
	wantInvalidClient(t, "CA-issued certificate", st, out, "registered")
	// Spec: oauth-clients / Certificate from the key set URL
	if st, out := e.clientCredentials(fromURI, "devuri"); st != 200 {
		t.Errorf("certificate at jwks_uri: %d %v", st, out)
	}
	st, out = e.clientCredentials(cert, "devuri")
	wantInvalidClient(t, "certificate not at jwks_uri", st, out, "registered")
	// No validity check: a self-signed certificate is bound as it is.
	e.srv.clockOffset.Add(int64(48 * time.Hour))
	if st, out := e.clientCredentials(cert, "dev"); st != 200 {
		t.Errorf("registered certificate past its validity: %d %v", st, out)
	}
}

// boundClients adds svc (tls_client_auth) and app (public, implicit
// access tokens allowed), both with certificate-bound tokens.
func boundClients(c *config.Config) {
	svc := mtlsClient("svc", config.SubjectDN, "CN=svc,O=Example")
	svc.RedirectURIs, svc.TLSClientCertificateBoundAccessTokens = []string{"http://svc.test/cb"}, true
	c.Clients = append(c.Clients, svc, config.ClientSeed{ClientID: "app", Public: true, RedirectURIs: []string{"http://app.test/cb"},
		ImplicitAccessToken: true, ImplicitIDToken: true, TLSClientCertificateBoundAccessTokens: true})
}

// accessCnf is the access token's cnf member.
func (e *env) accessCnf(tok map[string]any) map[string]any {
	e.t.Helper()
	cnf, _ := e.idClaims(tok["access_token"].(string))["cnf"].(map[string]any)
	return cnf
}

func TestMTLSBoundTokens(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, boundClients)
	cert, other := ca.leaf(t, nil), ca.leaf(t, nil)

	// Spec: oauth-clients / Bound token
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(url.Values{"client_id": {"svc"}, "redirect_uri": {"http://svc.test/cb"}, "response_type": {"code"}, "scope": {"openid"}})
	st, tok := e.certPost(cert, "/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"svc"}, "code": {code}, "redirect_uri": {"http://svc.test/cb"}}, "", "")
	if st != 200 || tok["token_type"] != "Bearer" {
		t.Fatalf("bound token: %d %v", st, tok)
	}
	if cnf := e.accessCnf(tok); cnf["x5t#S256"] != thumb(cert) || len(cnf) != 1 {
		t.Errorf("cnf %v, want x5t#S256 %s", cnf, thumb(cert))
	}

	// Spec: oauth-clients / Userinfo with the bound certificate
	at := tok["access_token"].(string)
	if res := e.certUserinfo(cert, at); res.StatusCode != 200 {
		t.Errorf("userinfo with the certificate: %d", res.StatusCode)
	}
	// Spec: oauth-clients / Userinfo without the bound certificate
	for name, c := range map[string]*tls.Certificate{"none": nil, "another": other} {
		res := e.certUserinfo(c, at)
		if res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Errorf("userinfo with %s certificate: %d %q", name, res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
	}

	// Spec: oauth-clients / Bound token without a certificate
	verifier, challenge := pkce()
	code = b.code(url.Values{"client_id": {"app"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid offline_access"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"}})
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}, "code_verifier": {verifier}}
	st, out := e.certPost(nil, "/token", form, "", "")
	if st != 400 || out["error"] != "invalid_request" || !strings.Contains(fmt.Sprint(out["error_description"]), "certificate") {
		t.Errorf("no certificate: %d %v", st, out)
	}
	st, tok = e.certPost(cert, "/token", form, "", "")
	if st != 200 || e.accessCnf(tok)["x5t#S256"] != thumb(cert) {
		t.Fatalf("the code after a refused request: %d %v", st, tok)
	}

	// Spec: oauth-clients / Public client's refresh token bound
	rt := tok["refresh_token"].(string)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}
	st, out = e.certPost(cert, "/token", refresh, "", "")
	if st != 200 || e.accessCnf(out)["x5t#S256"] != thumb(cert) {
		t.Fatalf("refresh with the certificate: %d %v", st, out)
	}
	refresh.Set("refresh_token", out["refresh_token"].(string))
	st, out = e.certPost(other, "/token", refresh, "", "")
	wantInvalidGrant(t, "refresh with another certificate", st, out)

	// Spec: oauth-clients / Implicit token for a bound client
	res, _ := b.follow(b.get("/authorize?" + url.Values{"client_id": {"app"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"id_token token"},
		"scope": {"openid"}, "nonce": {"n1"}, "state": {"s1"}}.Encode()))
	if f := fragmentParams(t, res); f.Get("error") != "invalid_request" || f.Has("access_token") {
		t.Errorf("implicit token: %v", f)
	}
}

// Spec: oauth-clients / Bound opaque token introspected
func TestMTLSBoundOpaqueToken(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, func(c *config.Config) {
		c.Emulate.Profile = "auth0"
		boundClients(c)
	})
	cert := ca.leaf(t, nil)
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(url.Values{"client_id": {"svc"}, "redirect_uri": {"http://svc.test/cb"}, "response_type": {"code"}, "scope": {"openid"}})
	st, tok := e.certPost(cert, "/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"svc"}, "code": {code}, "redirect_uri": {"http://svc.test/cb"}}, "", "")
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	at := tok["access_token"].(string)
	if strings.Count(at, ".") == 2 {
		t.Fatalf("not an opaque token: %s", at)
	}
	st, out := e.certPost(cert, "/introspect", url.Values{"token": {at}, "client_id": {"svc"}}, "", "")
	cnf, _ := out["cnf"].(map[string]any)
	if st != 200 || out["active"] != true || cnf["x5t#S256"] != thumb(cert) {
		t.Errorf("introspection: %d %v", st, out)
	}
	// Userinfo checks the binding of an opaque token too.
	if res := e.certUserinfo(nil, at); res.StatusCode != 401 {
		t.Errorf("opaque token without its certificate: %d", res.StatusCode)
	}
}

// certCodeTokens signs alice in for client id and redeems the code with
// certificate c.
func (e *env) certCodeTokens(c *tls.Certificate, id string) map[string]any {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(url.Values{"client_id": {id}, "redirect_uri": {"http://" + id + ".test/cb"}, "response_type": {"code"}, "scope": {"openid"}})
	st, tok := e.certPost(c, "/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code}, "redirect_uri": {"http://" + id + ".test/cb"}}, "", "")
	if st != 200 {
		e.t.Fatalf("token for %s: %d %v", id, st, tok)
	}
	return tok
}

func TestMTLSFaults(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, func(c *config.Config) {
		for _, x := range []struct{ id, fault string }{{"svc", faultMTLSWrongX5T}, {"svc2", faultMTLSNoCnf}} {
			cl := mtlsClient(x.id, config.SubjectDN, "CN=svc,O=Example")
			cl.RedirectURIs, cl.TLSClientCertificateBoundAccessTokens, cl.Fault = []string{"http://" + x.id + ".test/cb"}, true, x.fault
			c.Clients = append(c.Clients, cl)
		}
		c.Clients[0].Fault = faultMTLSWrongX5T // web, not bound
	})
	cert := ca.leaf(t, nil)

	// Spec: oauth-clients / Broken certificate-bound tokens
	tok := e.certCodeTokens(cert, "svc")
	cnf := e.accessCnf(tok)
	if x, _ := cnf["x5t#S256"].(string); x == "" || x == thumb(cert) || len(x) != 43 {
		t.Errorf("mtls_wrong_x5t: cnf %v", cnf)
	}
	if res := e.certUserinfo(cert, tok["access_token"].(string)); res.StatusCode != 401 {
		t.Errorf("userinfo with a wrong x5t#S256: %d", res.StatusCode)
	}
	tok = e.certCodeTokens(cert, "svc2")
	if cnf := e.accessCnf(tok); cnf != nil {
		t.Errorf("mtls_no_cnf: cnf %v", cnf)
	}

	// Spec: oauth-clients / Fault on an unbound client
	_, tok = e.webTokensTLS()
	if cnf := e.accessCnf(tok); cnf != nil {
		t.Errorf("unbound client with mtls_wrong_x5t: cnf %v", cnf)
	}
}

// webTokensTLS is webTokens for an env over TLS.
func (e *env) webTokensTLS() (*browser, map[string]any) {
	e.t.Helper()
	b, _ := e.signIn("alice", "alice-pass")
	code := b.code(url.Values{"client_id": {"web"}, "redirect_uri": {"http://app.test/cb"}, "response_type": {"code"}, "scope": {"openid"}})
	st, tok := e.certPost(nil, "/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {"http://app.test/cb"}}, "web", "web-secret")
	if st != 200 {
		e.t.Fatalf("token: %d %v", st, tok)
	}
	return b, tok
}

func TestMTLSTestToken(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, withAPI)
	cert := ca.leaf(t, nil)

	// Spec: oauth-clients / Certificate-bound test token
	st, body := e.testAPICall("POST", "/test/token", apiKey, `{"client_id": "web", "username": "alice", "scope": "openid", "x5t_s256": "`+thumb(cert)+`"}`)
	var tok map[string]any
	json.Unmarshal([]byte(body), &tok)
	if st != 200 || e.accessCnf(tok)["x5t#S256"] != thumb(cert) {
		t.Fatalf("test token: %d %s", st, body)
	}
	at := tok["access_token"].(string)
	if res := e.certUserinfo(cert, at); res.StatusCode != 200 {
		t.Errorf("userinfo with the certificate: %d", res.StatusCode)
	}
	if res := e.certUserinfo(nil, at); res.StatusCode != 401 {
		t.Errorf("userinfo without the certificate: %d", res.StatusCode)
	}

	// The client update sets certificate-bound tokens.
	if st, body := e.testAPICall("PATCH", "/test/clients/web", apiKey, `{"tls_client_certificate_bound_access_tokens": true}`); st != 204 {
		t.Fatalf("client update: %d %s", st, body)
	}
	if st, out := e.certPost(nil, "/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret"); st != 400 || out["error"] != "invalid_request" {
		t.Errorf("bound client without a certificate: %d %v", st, out)
	}
	if st, out := e.certPost(cert, "/token", url.Values{"grant_type": {"client_credentials"}}, "web", "web-secret"); st != 200 || e.accessCnf(out)["x5t#S256"] != thumb(cert) {
		t.Errorf("bound client with a certificate: %d %v", st, out)
	}

	// Spec: oauth-clients / Malformed test x5t_s256
	if st, body := e.testAPICall("POST", "/test/token", apiKey, `{"client_id": "web", "username": "alice", "x5t_s256": "abc"}`); st != 400 || !strings.Contains(body, "x5t_s256") {
		t.Errorf("malformed x5t_s256: %d %s", st, body)
	}
}

func TestMTLSRegistration(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, withRegistration)

	// Spec: oauth-clients / Registering an mTLS client
	st, out := e.regCall("POST", "/register", "", `{"client_name": "svc", "redirect_uris": ["http://svc.test/cb"], "grant_types": ["client_credentials"],
		"token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "svc.example.test", "tls_client_certificate_bound_access_tokens": true}`)
	if st != 201 || out["token_endpoint_auth_method"] != "tls_client_auth" || out["tls_client_auth_san_dns"] != "svc.example.test" ||
		out["tls_client_certificate_bound_access_tokens"] != true || out["client_secret"] != nil {
		t.Fatalf("registration: %d %v", st, out)
	}
	id := out["client_id"].(string)
	cert := ca.leaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"svc.example.test"} })
	st, tok := e.clientCredentials(cert, id)
	if st != 200 || e.accessCnf(tok)["x5t#S256"] != thumb(cert) {
		t.Errorf("registered client's token: %d %v", st, tok)
	}

	// Spec: oauth-clients / Registration without a subject
	st, out = e.regCall("POST", "/register", "", `{"redirect_uris": ["http://svc.test/cb"], "token_endpoint_auth_method": "tls_client_auth"}`)
	if st != 400 || out["error"] != "invalid_client_metadata" || !strings.Contains(fmt.Sprint(out["error_description"]), "tls_client_auth_subject_dn") {
		t.Errorf("no subject: %d %v", st, out)
	}
	// A self-signed client registers its certificate in jwks.
	self := selfSignedClientCert(t, "dev")
	st, out = e.regCall("POST", "/register", "", `{"redirect_uris": ["http://dev.test/cb"], "grant_types": ["client_credentials"],
		"token_endpoint_auth_method": "self_signed_tls_client_auth", "jwks": `+string(certJWKS(self))+`}`)
	if st != 201 {
		t.Fatalf("self-signed registration: %d %v", st, out)
	}
	if st, tok := e.clientCredentials(self, out["client_id"].(string)); st != 200 {
		t.Errorf("self-signed registered client: %d %v", st, tok)
	}
	// Without client certificates the methods are refused.
	plain := newEnvCfg(t, withRegistration)
	st, out = plain.regCall("POST", "/register", "", `{"redirect_uris": ["http://svc.test/cb"], "token_endpoint_auth_method": "tls_client_auth", "tls_client_auth_san_dns": "svc.example.test"}`)
	if st != 400 || !strings.Contains(fmt.Sprint(out["error_description"]), "tls.client_certificates") {
		t.Errorf("without client certificates: %d %v", st, out)
	}
}

func TestMTLSAdminForm(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, nil)
	a, csrf := e.signIn("admin", "admin-pass")
	save := func(f url.Values) (*http.Response, string) {
		f.Set("csrf", csrf)
		return a.post("/admin/clients/new", f)
	}

	// Spec: oauth-clients / Admin form sets mTLS
	res, _ := save(url.Values{"client_id": {"svc"}, "redirect_uris": {"http://svc.test/cb"}, "type": {"tls_client_auth"},
		"tls_subject_kind": {"subject_dn"}, "tls_subject_value": {"CN=svc"}, "tls_client_certificate_bound_access_tokens": {"on"}})
	wantRedirect(t, "create", res, "/admin/clients/svc?msg=created")
	c, _ := e.srv.store.Client("svc")
	if c.AuthMethod != config.AuthTLSClient || c.Secret != "" || c.TLSSubject == nil || *c.TLSSubject != (store.TLSSubject{Kind: "subject_dn", Value: "CN=svc"}) || !c.CertBoundTokens {
		t.Fatalf("stored client %+v", c)
	}
	_, body := a.get("/admin/clients/svc")
	for _, want := range []string{`value="tls_client_auth" selected`, `value="subject_dn" selected`, `value="CN=svc"`, `name="tls_client_certificate_bound_access_tokens" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("client page lacks %q", want)
		}
	}
	cert := ca.leaf(t, func(c *x509.Certificate) { c.Subject = pkix.Name{CommonName: "svc"} })
	if st, out := e.clientCredentials(cert, "svc"); st != 200 {
		t.Errorf("admin-made client's token: %d %v", st, out)
	}

	// Spec: oauth-clients / Admin form refuses an invalid name
	res, body = save(url.Values{"client_id": {"svc2"}, "redirect_uris": {"http://svc.test/cb"}, "type": {"tls_client_auth"},
		"tls_subject_kind": {"subject_dn"}, "tls_subject_value": {"CN=svc,=x"}})
	wantStatus(t, "invalid DN", res, body, 400, "tls_client_auth_subject_dn")
	if !strings.Contains(body, "like CN=my-app,O=Example") {
		t.Error("the invalid DN error does not say how to write one")
	}
	if _, err := e.srv.store.Client("svc2"); err == nil {
		t.Error("a refused client was stored")
	}
}

func TestMTLSDiscovery(t *testing.T) {
	t.Parallel()
	discovery := func(e *env) map[string]any {
		t.Helper()
		res, err := e.ts.Client().Get(e.ts.URL + "/.well-known/openid-configuration")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d map[string]any
		json.NewDecoder(res.Body).Decode(&d)
		return d
	}
	methods := func(d map[string]any) string { return fmt.Sprint(d["token_endpoint_auth_methods_supported"]) }

	// Spec: oauth-clients / Discovery with client certificates
	d := discovery(newMTLSEnv(t, newTestCA(t, "CA1"), nil))
	if m := methods(d); !strings.Contains(m, "tls_client_auth") || !strings.Contains(m, "self_signed_tls_client_auth") || d["tls_client_certificate_bound_access_tokens"] != true {
		t.Errorf("with client certificates: %s %v", m, d["tls_client_certificate_bound_access_tokens"])
	}
	// Without a CA only the self-signed method is offered.
	noCA := newEnvServing(t, true, `"tls": {"self_signed": true, "client_certificates": true},`, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if m := methods(discovery(noCA)); strings.Contains(strings.ReplaceAll(m, "self_signed_tls_client_auth", ""), "tls_client_auth") || !strings.Contains(m, "self_signed_tls_client_auth") {
		t.Errorf("without a CA: %s", m)
	}

	// Spec: oauth-clients / Discovery without client certificates
	d = discovery(newEnv(t))
	if m := methods(d); strings.Contains(m, "tls_client_auth") {
		t.Errorf("without client certificates: %s", m)
	}
	if _, ok := d["tls_client_certificate_bound_access_tokens"]; ok {
		t.Error("tls_client_certificate_bound_access_tokens without client certificates")
	}
}

// newMTLSProfileEnv is newMTLSEnv with an emulate block.
func newMTLSProfileEnv(t *testing.T, ca *testCA, block string, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvServing(t, true, fmt.Sprintf(`"tls": {"self_signed": true, "client_certificates": true, "client_ca": %q},`, ca.path)+block,
		mutate, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// profileClients adds svc (tls_client_auth, bound tokens) and sec (a
// secret, bound tokens).
func profileClients(c *config.Config) {
	svc := mtlsClient("svc", config.SubjectDN, "CN=svc,O=Example")
	svc.TLSClientCertificateBoundAccessTokens = true
	c.Clients = append(c.Clients, svc, config.ClientSeed{ClientID: "sec", ClientSecret: "sec-secret", RedirectURIs: []string{"http://sec.test/cb"},
		TLSClientCertificateBoundAccessTokens: true})
}

// tlsJSON fetches path from a server over TLS and returns its JSON.
func (e *env) tlsJSON(path string) map[string]any {
	e.t.Helper()
	res, err := e.ts.Client().Get(e.ts.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var d map[string]any
	json.NewDecoder(res.Body).Decode(&d)
	return d
}

func TestMTLSProfiles(t *testing.T) {
	t.Parallel()
	ca := newTestCA(t, "CA1")
	cert := ca.leaf(t, nil)
	cc := url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc"}}

	kc := newMTLSProfileEnv(t, ca, keycloakBlock, profileClients)
	// Spec: emulation-profiles / mTLS at the Keycloak realm
	st, tok := kc.certPost(cert, kcOIDC+"/token", cc, "", "")
	if st != 200 || kc.accessCnf(tok)["x5t#S256"] != thumb(cert) {
		t.Errorf("Keycloak realm: %d %v", st, tok)
	}
	if m := fmt.Sprint(kc.tlsJSON("/realms/" + keycloakRealm + "/.well-known/openid-configuration")["token_endpoint_auth_methods_supported"]); !strings.Contains(m, "tls_client_auth") {
		t.Errorf("realm discovery: %s", m)
	}
	// Spec: emulation-profiles / Certificate missing at the Keycloak realm
	st, out := kc.certPost(nil, kcOIDC+"/token", url.Values{"grant_type": {"client_credentials"}}, "sec", "sec-secret")
	if st != 400 || out["error"] != "invalid_request" || out["error_description"] != "Client Certification missing for MTLS HoK Token Binding" {
		t.Errorf("Keycloak without a certificate: %d %v", st, out)
	}
	// IdPify's own wording at the root path.
	st, out = kc.certPost(nil, "/token", url.Values{"grant_type": {"client_credentials"}}, "sec", "sec-secret")
	if st != 400 || out["error"] != "invalid_request" || out["error_description"] == "Client Certification missing for MTLS HoK Token Binding" {
		t.Errorf("root path without a certificate: %d %v", st, out)
	}

	// Spec: emulation-profiles / mTLS refused at another provider's paths
	okta := newMTLSProfileEnv(t, ca, oktaBlock, profileClients)
	st, out = okta.certPost(cert, oktaDefault+"/v1/token", cc, "", "")
	if st != 401 || out["error"] != "invalid_client" {
		t.Errorf("Okta token path: %d %v", st, out)
	}
	st, out = okta.certPost(cert, oktaDefault+"/v1/token", url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}, "sec", "sec-secret")
	if st != 400 || out["error"] != "invalid_request" {
		t.Errorf("Okta bound client: %d %v", st, out)
	}
	d := okta.tlsJSON(oktaDefault + "/.well-known/openid-configuration")
	if m := fmt.Sprint(d["token_endpoint_auth_methods_supported"]); strings.Contains(m, "tls_client_auth") || d["tls_client_certificate_bound_access_tokens"] != nil {
		t.Errorf("Okta discovery: %s %v", m, d["tls_client_certificate_bound_access_tokens"])
	}
	// IdPify's root paths keep mTLS under the profile.
	if st, out := okta.certPost(cert, "/token", cc, "", ""); st != 200 {
		t.Errorf("root path under Okta: %d %v", st, out)
	}
}

// TestMTLSCrossCheckArtifacts writes a client certificate, the JWKS and
// certificate-bound access tokens (correct, mtls_wrong_x5t, mtls_no_cnf)
// for tools/crosscheck, which recomputes the thumbprint independently.
func TestMTLSCrossCheckArtifacts(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("JWT_ALG_OUT")
	if dir == "" {
		t.Skip("JWT_ALG_OUT not set")
	}
	dir = filepath.Join(dir, "mtls")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, "CA1")
	e := newMTLSEnv(t, ca, func(c *config.Config) {
		for _, x := range []struct{ id, fault string }{{"svc", ""}, {"svc2", faultMTLSWrongX5T}, {"svc3", faultMTLSNoCnf}} {
			cl := mtlsClient(x.id, config.SubjectDN, "CN=svc,O=Example")
			cl.RedirectURIs, cl.TLSClientCertificateBoundAccessTokens, cl.Fault = []string{"http://" + x.id + ".test/cb"}, true, x.fault
			c.Clients = append(c.Clients, cl)
		}
	})
	cert := ca.leaf(t, nil)
	meta := map[string]any{}
	for name, id := range map[string]string{"bound": "svc", "wrong_x5t": "svc2", "no_cnf": "svc3"} {
		meta[name] = e.certCodeTokens(cert, id)["access_token"]
	}
	b, _ := json.Marshal(meta)
	jwks := e.tlsJSON("/jwks")
	jb, _ := json.Marshal(jwks)
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Leaf.Raw})
	for name, data := range map[string][]byte{"cert.pem": pemCert, "jwks.json": jb, "tokens.json": b} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
