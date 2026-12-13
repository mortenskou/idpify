// Command api is a stand-in for an API under test: GET /orders answers 200
// for a valid access token addressed to the orders API and 401 otherwise.
// It checks what an API must check: the algorithm (RS256 only, never from
// the token alone), the key (by kid from the issuer's JWKS, fetched again
// once for an unknown kid), the signature, iss, aud, exp and nbf.
//
// With -naive it skips the algorithm, key and signature checks, as a buggy
// API might, so that the fault check can be seen to catch it.
//
// Standard library only.
package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

func main() {
	issuer := flag.String("issuer", "http://localhost:8080", "the IdP's issuer; its keys are at {issuer}/jwks")
	audience := flag.String("audience", "orders", "the aud an access token must have")
	listen := flag.String("listen", "127.0.0.1:4000", "address to listen on")
	naive := flag.Bool("naive", false, "skip the signature check (a bug, for the demonstration)")
	flag.Parse()

	v := &verifier{issuer: *issuer, audience: *audience, naive: *naive}
	http.HandleFunc("GET /orders", func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			unauthorized(w, "no bearer token")
			return
		}
		claims, err := v.verify(token)
		if err != nil {
			unauthorized(w, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"orders": []string{"4711"}, "sub": claims["sub"]})
	})
	log.Printf("orders API on %s (naive: %v)", *listen, *naive)
	log.Fatal(http.ListenAndServe(*listen, nil))
}

func unauthorized(w http.ResponseWriter, reason string) {
	log.Printf("401: %s", reason)
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	http.Error(w, reason, http.StatusUnauthorized)
}

type verifier struct {
	issuer, audience string
	naive            bool

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
}

func (v *verifier) verify(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodePart(parts[0], &header); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if !v.naive {
		// The algorithm comes from this API's configuration: RS256. A token
		// that says none, HS256 or PS256 is refused before any key is used.
		if header.Alg != "RS256" {
			return nil, fmt.Errorf("algorithm %q is not RS256", header.Alg)
		}
		key, err := v.key(header.Kid)
		if err != nil {
			return nil, err
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return nil, errors.New("signature is not base64url")
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
			return nil, errors.New("bad signature")
		}
	}
	var claims map[string]any
	if err := decodePart(parts[1], &claims); err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	if claims["iss"] != v.issuer {
		return nil, fmt.Errorf("issuer %v is not %s", claims["iss"], v.issuer)
	}
	if !hasAudience(claims["aud"], v.audience) {
		return nil, fmt.Errorf("audience %v is not %s", claims["aud"], v.audience)
	}
	now := float64(time.Now().Unix())
	const leeway = 30
	exp, ok := claims["exp"].(float64)
	if !ok || now > exp+leeway {
		return nil, errors.New("expired")
	}
	if nbf, ok := claims["nbf"].(float64); ok && now < nbf-leeway {
		return nil, errors.New("not valid yet")
	}
	return claims, nil
}

func hasAudience(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		return slices.Contains(a, any(want))
	}
	return false
}

// key returns the issuer's RSA key with this kid. An unknown kid makes it
// fetch the JWKS again, at most once a minute, as after a key rotation.
func (v *verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if time.Since(v.fetched) > time.Minute {
		if err := v.fetch(); err != nil {
			return nil, err
		}
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
	}
	return nil, fmt.Errorf("no key with kid %q", kid)
}

func (v *verifier) fetch() error {
	resp, err := http.Get(v.issuer + "/jwks")
	if err != nil {
		return fmt.Errorf("fetching the JWKS: %w", err)
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kty, Kid, Alg, N, E string
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return fmt.Errorf("reading the JWKS: %w", err)
	}
	v.keys = map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		v.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	v.fetched = time.Now()
	return nil
}

func decodePart(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("not base64url")
	}
	return json.Unmarshal(b, v)
}
