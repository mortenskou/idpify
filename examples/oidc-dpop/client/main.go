// Command client shows DPoP (RFC 9449) against IdPify: it makes an ES256
// key, gets a DPoP-bound access token with the password grant, calls
// userinfo with the token and a proof, and checks that a replayed proof, a
// proof for another URL and the token sent as Bearer are refused.
//
// Standard library only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding

func main() {
	issuer := flag.String("issuer", "http://localhost:8080", "IdPify's issuer")
	client := flag.String("client", "app", "client ID")
	flag.Parse()
	secret := os.Getenv("IDP_CLIENT_SECRET")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	p := &prover{key: key}
	fmt.Println("key thumbprint (cnf.jkt):", p.thumbprint())

	// 1. A token request with a proof gets a bound token.
	tokenURL := *issuer + "/token"
	form := url.Values{"grant_type": {"password"}, "username": {"alice"},
		"password": {"alice-pass"}, "scope": {"openid email"}}
	req, _ := http.NewRequest("POST", tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(*client, secret)
	req.Header.Set("DPoP", p.proof("POST", tokenURL, ""))
	status, body := do(req)
	if status != 200 {
		fail("token request: %d %s", status, body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	check(json.Unmarshal(body, &tok))
	var claims struct {
		Cnf struct {
			Jkt string `json:"jkt"`
		} `json:"cnf"`
	}
	payload, _ := b64.DecodeString(strings.Split(tok.AccessToken, ".")[1])
	check(json.Unmarshal(payload, &claims))
	fmt.Printf("token_type %s, cnf.jkt %s\n", tok.TokenType, claims.Cnf.Jkt)
	if tok.TokenType != "DPoP" || claims.Cnf.Jkt != p.thumbprint() {
		fail("the access token is not bound to the key")
	}

	// 2. Userinfo with the DPoP scheme and a proof for this request.
	userinfo := *issuer + "/userinfo"
	proof := p.proof("GET", userinfo, tok.AccessToken)
	status, body = call(userinfo, "DPoP "+tok.AccessToken, proof)
	fmt.Printf("userinfo with a proof: %d %s\n", status, strings.TrimSpace(string(body)))
	if status != 200 {
		fail("userinfo refused a valid proof")
	}

	// 3. What must be refused.
	refused := func(what string, status int, header string) {
		fmt.Printf("%s: %d %s\n", what, status, header)
		if status != 401 {
			fail("%s was accepted", what)
		}
	}
	status, _, h := callH(userinfo, "DPoP "+tok.AccessToken, proof)
	refused("the same proof again", status, h)
	status, _, h = callH(userinfo, "DPoP "+tok.AccessToken, p.proof("GET", *issuer+"/other", tok.AccessToken))
	refused("a proof for another URL", status, h)
	status, _, h = callH(userinfo, "Bearer "+tok.AccessToken, "")
	refused("the bound token as Bearer", status, h)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	status, _, h = callH(userinfo, "DPoP "+tok.AccessToken, (&prover{key: other}).proof("GET", userinfo, tok.AccessToken))
	refused("a proof signed by another key", status, h)
}

type prover struct{ key *ecdsa.PrivateKey }

// jwk is the public key, with its members in the order RFC 7638 hashes.
func (p *prover) jwk() string {
	x := make([]byte, 32)
	y := make([]byte, 32)
	p.key.PublicKey.X.FillBytes(x)
	p.key.PublicKey.Y.FillBytes(y)
	return fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, b64.EncodeToString(x), b64.EncodeToString(y))
}

func (p *prover) thumbprint() string {
	sum := sha256.Sum256([]byte(p.jwk()))
	return b64.EncodeToString(sum[:])
}

// proof makes a DPoP proof JWT for one request; with an access token it
// carries ath, the token's hash.
func (p *prover) proof(method, u, accessToken string) string {
	jti := make([]byte, 16)
	rand.Read(jti)
	header := `{"typ":"dpop+jwt","alg":"ES256","jwk":` + p.jwk() + `}`
	claims := map[string]any{"jti": b64.EncodeToString(jti), "htm": method, "htu": u, "iat": time.Now().Unix()}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = b64.EncodeToString(sum[:])
	}
	cb, _ := json.Marshal(claims)
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString(cb)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, p.key, digest[:])
	check(err)
	sig := make([]byte, 64) // r||s, 32 bytes each, not DER
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64.EncodeToString(sig)
}

func call(u, authorization, proof string) (int, []byte) {
	status, body, _ := callH(u, authorization, proof)
	return status, body
}

func callH(u, authorization, proof string) (int, []byte, string) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Authorization", authorization)
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := http.DefaultClient.Do(req)
	check(err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, resp.Header.Get("WWW-Authenticate")
}

func do(req *http.Request) (int, []byte) {
	resp, err := http.DefaultClient.Do(req)
	check(err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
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
