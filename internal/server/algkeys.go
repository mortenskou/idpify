package server

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/mortenskou/idpify/internal/config"
	"github.com/mortenskou/idpify/internal/jose"
	"github.com/mortenskou/idpify/internal/store"
)

// Keys of the signing algorithms besides RS256 (PS256, ES256, RS384, RS512,
// ES384 and EdDSA, enabled in signing.algorithms). Each has its own key, generated and kept in the data
// directory like the RS256 key (signing_key_<alg>.pem and, after a
// rotation, signing_key_<alg>_previous.pem, then _previous_2.pem and on for
// older ones; no certificates, since SAML
// uses only the RS256 key), or configured in signing.keys and then used as
// given and never written.

// algKeyFile and algPrevKeyFile name the key files of alg; i counts the
// previous keys from the newest, 0.
func algKeyFile(alg string) string { return "signing_key_" + strings.ToLower(alg) + ".pem" }
func algPrevKeyFile(alg string, i int) string {
	return prevName("signing_key_"+strings.ToLower(alg)+"_previous.pem", i)
}

// prevName is the file name of the previous key i (0 the newest): name
// itself for 0, then name with _2, _3 and on before .pem.
func prevName(name string, i int) string {
	if i == 0 {
		return name
	}
	return strings.TrimSuffix(name, ".pem") + "_" + strconv.Itoa(i+1) + ".pem"
}

// generateAlgKey makes a new key for alg: P-256 for ES256, P-384 for
// ES384, Ed25519 for EdDSA, and RSA 2048 for the RSA algorithms.
func generateAlgKey(alg string) (*jose.Signer, error) {
	var key crypto.Signer
	var err error
	switch alg {
	case jose.ES256:
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case jose.ES384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case jose.EdDSA:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		return nil, err
	}
	return jose.NewSignerAlg(alg, key)
}

// parseAlgKeyPEM reads a private key for alg from PEM: PKCS#8, or SEC 1
// (EC PRIVATE KEY) for ES256 and ES384 and PKCS#1 (RSA PRIVATE KEY) for the
// RSA algorithms, and checks that it fits alg.
func parseAlgKeyPEM(b []byte, alg string) (*jose.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("no PEM block")
	}
	var parsed any
	var err error
	switch {
	case blk.Type == "EC PRIVATE KEY" && (alg == jose.ES256 || alg == jose.ES384):
		parsed, err = x509.ParseECPrivateKey(blk.Bytes)
	case blk.Type == "RSA PRIVATE KEY" && alg != jose.ES256 && alg != jose.ES384 && alg != jose.EdDSA:
		parsed, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	default:
		parsed, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	}
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("not a signing key (%T)", parsed)
	}
	return jose.NewSignerAlg(alg, key)
}

// algKeyPEM is a signer's private key as PKCS#8 PEM.
func algKeyPEM(s *jose.Signer) ([]byte, error) {
	var key any = s.Key
	switch {
	case s.EC != nil:
		key = s.EC
	case s.Ed != nil:
		key = s.Ed
	}
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

// sameKey reports whether two signers hold the same key.
func sameKey(a, b *jose.Signer) bool {
	switch {
	case a.EC != nil:
		return b.EC != nil && a.EC.Equal(b.EC)
	case a.Ed != nil:
		return b.Ed != nil && a.Ed.Equal(b.Ed)
	}
	return b.Key != nil && a.Key.Equal(b.Key)
}

// loadAlgKeys returns the keys of every enabled algorithm besides RS256,
// which of them are configured (not saved), and whether more previous keys
// were stored than signing.previous_keys keeps. dir is the data directory,
// "" in memory.
func loadAlgKeys(cfg *config.Config, dir string) (map[string]jose.Pair, map[string]bool, bool, error) {
	pairs, configured, cut := map[string]jose.Pair{}, map[string]bool{}, false
	for _, alg := range cfg.SigningAlgorithms() {
		if alg == jose.RS256 {
			continue
		}
		if path := cfg.Signing.Keys[alg]; path != "" {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, false, fmt.Errorf("signing.keys: %s key: %w", alg, err)
			}
			s, err := parseAlgKeyPEM(b, alg)
			if err != nil {
				return nil, nil, false, fmt.Errorf("signing.keys: %s key %s: %v", alg, path, err)
			}
			pairs[alg], configured[alg] = jose.Pair{Current: s}, true
			continue
		}
		p, c, err := loadOrCreateAlgKey(dir, alg, cfg.PreviousKeys())
		if err != nil {
			return nil, nil, false, err
		}
		pairs[alg], cut = p, cut || c
	}
	return pairs, configured, cut, nil
}

// loadOrCreateAlgKey reads alg's current and previous keys from dir, or
// generates a current key and saves it there. A file that cannot be used
// stops startup and is left alone; a previous key equal to the current one
// (a rotation cut short) is ignored. At most keep previous keys are
// returned; cut reports that more were stored.
func loadOrCreateAlgKey(dir, alg string, keep int) (p jose.Pair, cut bool, err error) {
	if dir == "" {
		s, err := generateAlgKey(alg)
		return jose.Pair{Current: s}, false, err
	}
	read := func(name string) (*jose.Signer, error) {
		path := filepath.Join(dir, name)
		b, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s signing key %s: %w", alg, path, err)
		}
		s, err := parseAlgKeyPEM(b, alg)
		if err != nil {
			return nil, fmt.Errorf("%s signing key %s: %v", alg, path, err)
		}
		return s, nil
	}
	cur, err := read(algKeyFile(alg))
	if err != nil {
		return jose.Pair{}, false, err
	}
	if cur == nil {
		if cur, err = generateAlgKey(alg); err != nil {
			return jose.Pair{}, false, err
		}
		b, err := algKeyPEM(cur)
		if err != nil {
			return jose.Pair{}, false, err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return jose.Pair{}, false, err
		}
		if err := writeFileAtomic(filepath.Join(dir, algKeyFile(alg)), b, 0o600); err != nil {
			return jose.Pair{}, false, fmt.Errorf("%s signing key: %w", alg, err)
		}
	}
	p = jose.Pair{Current: cur}
	for i := range config.MaxPreviousKeys {
		prev, err := read(algPrevKeyFile(alg, i))
		if err != nil {
			return jose.Pair{}, false, err
		}
		if prev == nil {
			break
		}
		if sameKey(prev, cur) {
			continue
		}
		if len(p.Previous) == keep {
			cut = true
			break
		}
		p.Previous = append(p.Previous, prev)
	}
	return p, cut, nil
}

// normalizeAlg stores RS256, the default, as empty.
func normalizeAlg(alg string) string {
	if alg == jose.RS256 {
		return ""
	}
	return alg
}

// algOr returns alg, or RS256 when it is empty.
func algOr(alg string) string {
	if alg == "" {
		return jose.RS256
	}
	return alg
}

// checkStoredClientAlgs refuses to start when a stored client (saved in the
// admin UI or registered) uses an algorithm that is no longer enabled: its
// tokens must never quietly fall back to RS256.
func (s *Server) checkStoredClientAlgs() error {
	for _, c := range s.store.Clients() {
		for _, a := range [][2]string{{"id_token_signed_response_alg", c.IDTokenAlg}, {"access_token_signed_response_alg", c.AccessTokenAlg}, {"authorization_signed_response_alg", c.AuthorizationAlg}, {"userinfo_signed_response_alg", c.UserinfoAlg}} {
			if !s.cfg.AlgorithmEnabled(a[1]) {
				return fmt.Errorf("client %q has %s %s, which is not enabled: enable %s in signing.algorithms, or change the client (in the admin UI while %s is enabled, or in store.json)",
					c.ID, a[0], a[1], a[1], a[1])
			}
			if err := s.cfg.CheckClientAlg(a[0], a[1]); err != nil {
				return fmt.Errorf("client %q: %w (in the admin UI under another profile, or in store.json)", c.ID, err)
			}
		}
		if err := config.CheckClientSecretAlgs(c.Public, c.AuthMethod, c.Secret, c.IDTokenAlg, c.Fault); err != nil {
			return fmt.Errorf("client %q: %w (change it in store.json)", c.ID, err)
		}
		if err := s.checkFAPI(c); err != nil {
			return fmt.Errorf("client %q: %w (or turn FAPI off for it in the admin UI or store.json)", c.ID, err)
		}
	}
	return nil
}

// rsaPublicPEM is the PEM of an RSA public key exactly as pem.EncodeToMemory
// writes a PKIX PUBLIC KEY block (64-character lines, final newline): what
// most libraries produce from the JWK, and the HMAC key of the alg_hs256
// fault.
func rsaPublicPEM(key *rsa.PrivateKey) []byte {
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// signAs signs claims for client c with alg: with the snapshot's current
// key of alg, or for HS256 keyed with the client's secret (no kid).
func signAs(keys *keySnapshot, c *store.Client, alg string, claims map[string]any, typ string) (string, error) {
	if alg == jose.HS256 {
		return jose.SignSecret(claims, typ, "", []byte(c.Secret))
	}
	return keys.set.SignAlg(alg, claims, typ)
}

// signWrongAlg signs for the wrong_alg fault: validly, with a published
// key, but with an algorithm other than alg (the client's). HS256 becomes a
// valid RS256 token by the published RS256 key (the default). RS256 becomes
// a PSS signature by the RS256 key under its kid; PS256, RS384 and RS512 a
// PKCS#1 v1.5 SHA-256 (RS256) signature by their own key under its kid;
// ES256, ES384 and EdDSA a normal RS256 token, except for an access token,
// which the identity provider's own endpoints must refuse too, and which
// therefore gets the PSS signature by the RS256 key.
func signWrongAlg(keys *keySnapshot, alg string, claims map[string]any, typ string, access bool) (string, error) {
	nonRSA := alg == jose.ES256 || alg == jose.ES384 || alg == jose.EdDSA
	switch {
	case alg == jose.RS256 || nonRSA && access:
		rs := keys.current.signer
		return (&jose.Signer{Key: rs.Key, Alg: jose.PS256, KID: rs.KID}).Sign(claims, typ)
	case alg == jose.PS256 || alg == jose.RS384 || alg == jose.RS512:
		own := keys.others[alg].Current
		return (&jose.Signer{Key: own.Key, Alg: jose.RS256, KID: own.KID}).Sign(claims, typ)
	}
	return keys.set.SignAlg(jose.RS256, claims, typ)
}
