// Command client is a FAPI 2.0 client (Security Profile with Message
// Signing) against IdPify. It publishes its key set, pushes a signed
// request object to /par with a private_key_jwt assertion, signs alice in
// as a browser would, checks the signed (JARM) authorization response,
// redeems the code with a DPoP proof, refreshes, calls userinfo, and checks
// what FAPI 2.0 refuses.
//
// Standard library only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

const (
	clientID    = "bank"
	keyID       = "bank-1"
	redirectURI = "http://127.0.0.1:3000/callback"
)

func main() {
	issuer := flag.String("issuer", "https://localhost:8443", "IdPify's issuer")
	caFile := flag.String("cacert", "data/tls_cert.pem", "IdPify's self-signed certificate")
	jwksAddr := flag.String("jwks", "127.0.0.1:3001", "where to publish the client's key set (its jwks_uri)")
	flag.Parse()

	pem, err := os.ReadFile(*caFile)
	check(err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fail("no certificate in %s", *caFile)
	}
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{
		Timeout:   10 * time.Second,
		Jar:       jar,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		// The redirects are followed by hand, as the browser's steps.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// The client's signing key, published at its jwks_uri, and a separate
	// DPoP key.
	clientKey := newKey()
	dpopKey := newKey()
	serveJWKS(*jwksAddr, clientKey)
	c := &client{hc: hc, issuer: *issuer, key: clientKey, dpop: dpopKey}

	var disc struct {
		PAR      string `json:"pushed_authorization_request_endpoint"`
		Token    string `json:"token_endpoint"`
		Userinfo string `json:"userinfo_endpoint"`
		JWKS     string `json:"jwks_uri"`
	}
	c.getJSON(*issuer+"/.well-known/openid-configuration", &disc)
	fmt.Println("1. Discovery:", disc.PAR)

	// 2. A signed request object, pushed with a client assertion.
	verifier := b64.EncodeToString(random(32))
	sum := sha256.Sum256([]byte(verifier))
	state, nonce := b64.EncodeToString(random(16)), b64.EncodeToString(random(16))
	now := time.Now()
	object := clientKey.sign(map[string]any{"alg": "ES256", "kid": keyID, "typ": "oauth-authz-req+jwt"}, map[string]any{
		"iss": clientID, "client_id": clientID, "aud": *issuer, "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		"response_type": "code", "response_mode": "jwt", "redirect_uri": redirectURI, "scope": "openid email offline_access",
		"state": state, "nonce": nonce, "code_challenge": b64.EncodeToString(sum[:]), "code_challenge_method": "S256",
	})
	st, out := c.post(disc.PAR, c.withAssertion(url.Values{"request": {object}}), "")
	if st != http.StatusCreated {
		fail("push: %d %v", st, out)
	}
	requestURI := out["request_uri"].(string)
	fmt.Println("2. Pushed: request_uri", requestURI[:40]+"...")

	// 3. The browser: the authorization request names only the pushed one.
	callback := c.browse(*issuer + "/authorize?" + url.Values{"client_id": {clientID}, "request_uri": {requestURI}}.Encode())
	cb, _ := url.Parse(callback)
	q := cb.Query()
	if len(q) != 1 || q.Get("response") == "" {
		fail("the callback holds %v, want only response", q)
	}
	claims := c.verifyIdP(disc.JWKS, q.Get("response"))
	if claims["iss"] != *issuer || claims["aud"] != clientID || claims["state"] != state || claims["code"] == nil {
		fail("response claims %v", claims)
	}
	fmt.Println("3. Signed authorization response: iss", claims["iss"], "aud", claims["aud"], "state matches")

	// 4. The code, redeemed. Without a proof the request is refused, and
	// the code is still good.
	redeem := url.Values{"grant_type": {"authorization_code"}, "code": {claims["code"].(string)},
		"redirect_uri": {redirectURI}, "code_verifier": {verifier}}
	st, out = c.post(disc.Token, c.withAssertion(redeem), "")
	wantError("4. Token request without a DPoP proof", st, out, http.StatusBadRequest, "invalid_request")
	st, tokens := c.post(disc.Token, c.withAssertion(redeem), c.proof("POST", disc.Token, ""))
	if st != http.StatusOK || tokens["token_type"] != "DPoP" {
		fail("redeem: %d %v", st, tokens)
	}
	access := tokens["access_token"].(string)
	cnf, _ := payload(access)["cnf"].(map[string]any)
	if cnf["jkt"] != dpopKey.thumbprint() {
		fail("cnf %v, want jkt %s", cnf, dpopKey.thumbprint())
	}
	if idt := payload(tokens["id_token"].(string)); idt["nonce"] != nonce || idt["sub"] != "alice-1" {
		fail("ID token claims %v", idt)
	}
	fmt.Println("   With a proof: token_type DPoP, cnf.jkt is the DPoP key's thumbprint")

	// 5. Userinfo with the bound token and a proof for that request.
	ui := c.userinfo(disc.Userinfo, access)
	fmt.Println("5. Userinfo:", ui["sub"], ui["email"])

	// 6. The refresh token is not rotated: it works again and again.
	refresh := tokens["refresh_token"].(string)
	for i := 1; i <= 2; i++ {
		st, out = c.post(disc.Token, c.withAssertion(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}),
			c.proof("POST", disc.Token, ""))
		if st != http.StatusOK || out["token_type"] != "DPoP" {
			fail("refresh %d: %d %v", i, st, out)
		}
		if _, ok := out["refresh_token"]; ok {
			fail("refresh %d returned a new refresh token", i)
		}
	}
	fmt.Println("6. Refreshed twice with the same refresh token")

	// 7. What FAPI 2.0 refuses.
	st, out = c.post(disc.PAR, c.withAssertion(url.Values{"response_type": {"code"}, "redirect_uri": {redirectURI}, "scope": {"openid"}}), "")
	wantError("7. Parameters pushed without a request object", st, out, http.StatusBadRequest, "invalid_request_object")
	form := url.Values{"request": {object}, "client_id": {clientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {c.assertion(disc.PAR)}}
	st, out = c.post(disc.PAR, form, "")
	wantError("   An assertion addressed to the endpoint, not the issuer", st, out, http.StatusUnauthorized, "invalid_client")
}

// client holds what every request needs.
type client struct {
	hc     *http.Client
	issuer string
	key    *key
	dpop   *key
}

// assertion is a private_key_jwt client assertion with aud.
func (c *client) assertion(aud string) string {
	now := time.Now()
	return c.key.sign(map[string]any{"alg": "ES256", "kid": keyID, "typ": "JWT"}, map[string]any{
		"iss": clientID, "sub": clientID, "aud": aud, "jti": b64.EncodeToString(random(16)),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	})
}

// withAssertion adds the client's authentication to form: FAPI 2.0 wants
// the issuer itself as the assertion's audience.
func (c *client) withAssertion(form url.Values) url.Values {
	form.Set("client_id", clientID)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", c.assertion(c.issuer))
	return form
}

// proof is a DPoP proof for a request; ath is the access token it carries.
func (c *client) proof(method, target, access string) string {
	claims := map[string]any{"jti": b64.EncodeToString(random(16)), "htm": method, "htu": target, "iat": time.Now().Unix()}
	if access != "" {
		h := sha256.Sum256([]byte(access))
		claims["ath"] = b64.EncodeToString(h[:])
	}
	return c.dpop.sign(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": c.dpop.jwk()}, claims)
}

// post sends form (and a DPoP proof when given) and returns the status and
// the JSON answer.
func (c *client) post(target string, form url.Values, proof string) (int, map[string]any) {
	req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	res, err := c.hc.Do(req)
	check(err)
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (c *client) getJSON(target string, v any) {
	res, err := c.hc.Get(target)
	check(err)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fail("GET %s: %d", target, res.StatusCode)
	}
	check(json.NewDecoder(res.Body).Decode(v))
}

func (c *client) userinfo(target, access string) map[string]any {
	req, _ := http.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Authorization", "DPoP "+access)
	req.Header.Set("DPoP", c.proof("GET", target, access))
	res, err := c.hc.Do(req)
	check(err)
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode != http.StatusOK || out["sub"] != "alice-1" {
		fail("userinfo: %d %v", res.StatusCode, out)
	}
	return out
}

var flowRE = regexp.MustCompile(`name="flow" value="([^"]*)"`)

// browse follows IdPify's redirects from start as a browser would, signs
// alice in on the sign-in page, and returns the redirect to the app.
func (c *client) browse(start string) string {
	next := start
	for range 10 {
		res, err := c.hc.Get(next)
		check(err)
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if m := flowRE.FindSubmatch(body); res.StatusCode == http.StatusOK && m != nil {
			res, err = c.hc.PostForm(c.issuer+"/login", url.Values{"flow": {string(m[1])}, "username": {"alice"}, "password": {"alice-pass"}})
			check(err)
			res.Body.Close()
		}
		loc := res.Header.Get("Location")
		switch {
		case loc == "":
			fail("no redirect from %s: %d %s", next, res.StatusCode, body)
		case strings.HasPrefix(loc, redirectURI+"?"):
			return loc
		case strings.HasPrefix(loc, "/"):
			next = c.issuer + loc
		default:
			fail("redirected to %s", loc)
		}
	}
	fail("too many redirects")
	return ""
}

// verifyIdP checks a JWT IdPify signed with ES256 against its published
// keys and returns the claims.
func (c *client) verifyIdP(jwksURI, tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		fail("not a JWT: %s", tok)
	}
	var header map[string]any
	hb, _ := b64.DecodeString(parts[0])
	check(json.Unmarshal(hb, &header))
	if header["alg"] != "ES256" {
		fail("response alg %v, want ES256", header["alg"])
	}
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	c.getJSON(jwksURI, &set)
	for _, k := range set.Keys {
		if k["kid"] != header["kid"] || k["kty"] != "EC" {
			continue
		}
		x, _ := b64.DecodeString(k["x"])
		y, _ := b64.DecodeString(k["y"])
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		check(err)
		sig, _ := b64.DecodeString(parts[2])
		h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			fail("the response's signature does not verify")
		}
		return payload(tok)
	}
	fail("no published key %v", header["kid"])
	return nil
}

// key is an ES256 key.
type key struct{ *ecdsa.PrivateKey }

func newKey() *key {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	return &key{k}
}

func (k *key) jwk() map[string]any {
	b, err := k.PublicKey.Bytes()
	check(err)
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(b[1:33]), "y": b64.EncodeToString(b[33:])}
}

// thumbprint is the key's RFC 7638 thumbprint.
func (k *key) thumbprint() string {
	j := k.jwk()
	h := sha256.Sum256(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, j["x"], j["y"]))
	return b64.EncodeToString(h[:])
}

// sign makes a JWS with a raw r||s ES256 signature.
func (k *key) sign(header, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	input := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.PrivateKey, h[:])
	check(err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig)
}

// serveJWKS publishes the client's public key at http://addr/jwks, where
// IdPify fetches it (the client's jwks_uri).
func serveJWKS(addr string, k *key) {
	j := k.jwk()
	j["kid"], j["use"], j["alg"] = keyID, "sig", "ES256"
	body, _ := json.Marshal(map[string]any{"keys": []any{j}})
	ln, err := net.Listen("tcp", addr)
	check(err)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
	go func() {
		if err := http.Serve(ln, mux); err != nil && !errors.Is(err, net.ErrClosed) {
			fail("key set: %v", err)
		}
	}()
}

// payload decodes a JWT's claims without checking it.
func payload(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		fail("not a JWT: %s", tok)
	}
	b, _ := b64.DecodeString(parts[1])
	var claims map[string]any
	check(json.Unmarshal(b, &claims))
	return claims
}

func wantError(what string, st int, out map[string]any, status int, code string) {
	if st != status || out["error"] != code {
		fail("%s: %d %v, want %d %s", what, st, out, status, code)
	}
	fmt.Printf("%s: %d %s\n", what, st, code)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func check(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}
