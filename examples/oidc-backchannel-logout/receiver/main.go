// Command receiver is an app's back-channel logout endpoint: IdPify POSTs a
// logout token to it when a user's session ends. It verifies the token as
// OpenID Connect Back-Channel Logout 1.0 asks (RS256 signature by a key from
// the issuer's JWKS, iss, aud, iat and exp, typ logout+jwt, the logout
// event, a sid or sub, and no nonce), answers 200 or 400, and lists the
// logouts it accepted at GET /logouts, so a test can check them.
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
	"strings"
	"sync"
	"time"
)

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

type logout struct {
	Sid string `json:"sid"`
	Sub string `json:"sub"`
}

func main() {
	issuer := flag.String("issuer", "http://localhost:8080", "the IdP's issuer; its keys are at {issuer}/jwks")
	clientID := flag.String("client", "app", "this app's client ID, the logout token's aud")
	listen := flag.String("listen", "127.0.0.1:3000", "address to listen on")
	flag.Parse()

	var mu sync.Mutex
	logouts := []logout{}
	http.HandleFunc("POST /backchannel-logout", func(w http.ResponseWriter, r *http.Request) {
		claims, err := verify(r.PostFormValue("logout_token"), *issuer, *clientID)
		if err != nil {
			log.Printf("refused a logout token: %v", err)
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":"invalid_request","error_description":%q}`, err.Error())
			return
		}
		l := logout{}
		l.Sid, _ = claims["sid"].(string)
		l.Sub, _ = claims["sub"].(string)
		// Here a real app ends its own session with this sid (or every
		// session of this sub).
		log.Printf("logout: sid=%s sub=%s", l.Sid, l.Sub)
		mu.Lock()
		logouts = append(logouts, l)
		mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
	})
	http.HandleFunc("GET /logouts", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(logouts)
	})
	log.Printf("back-channel logout receiver on %s", *listen)
	log.Fatal(http.ListenAndServe(*listen, nil))
}

func verify(token, issuer, clientID string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	var header struct {
		Alg, Kid, Typ string
	}
	if err := decode(parts[0], &header); err != nil {
		return nil, err
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("algorithm %q is not RS256", header.Alg)
	}
	if header.Typ != "logout+jwt" {
		return nil, fmt.Errorf("typ %q is not logout+jwt", header.Typ)
	}
	key, err := fetchKey(issuer, header.Kid)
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
	var c map[string]any
	if err := decode(parts[1], &c); err != nil {
		return nil, err
	}
	if c["iss"] != issuer {
		return nil, fmt.Errorf("iss %v is not %s", c["iss"], issuer)
	}
	if c["aud"] != clientID {
		return nil, fmt.Errorf("aud %v is not %s", c["aud"], clientID)
	}
	now := float64(time.Now().Unix())
	if exp, ok := c["exp"].(float64); !ok || now > exp+30 {
		return nil, errors.New("expired")
	}
	if iat, ok := c["iat"].(float64); !ok || iat > now+30 {
		return nil, errors.New("no iat, or iat in the future")
	}
	events, _ := c["events"].(map[string]any)
	if _, ok := events[logoutEvent]; !ok {
		return nil, errors.New("no back-channel logout event")
	}
	if _, ok := c["nonce"]; ok {
		return nil, errors.New("a logout token must not have a nonce")
	}
	if c["sid"] == nil && c["sub"] == nil {
		return nil, errors.New("neither sid nor sub")
	}
	return c, nil
}

// fetchKey reads the issuer's JWKS and returns the RSA key with this kid.
// A real app caches the JWKS and fetches it again for an unknown kid.
func fetchKey(issuer, kid string) (*rsa.PublicKey, error) {
	resp, err := http.Get(issuer + "/jwks")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct{ Kty, Kid, N, E string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid != kid {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			break
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	}
	return nil, fmt.Errorf("no RSA key with kid %q", kid)
}

func decode(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return errors.New("not base64url")
	}
	return json.Unmarshal(b, v)
}
