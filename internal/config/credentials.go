package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/mortenskou/idpify/internal/store"
)

// checkCredentials refuses a user seed's stored credentials that cannot
// work: both forms of one secret, a hash the store cannot check, and a
// passkey without an ID or with a key that does not fit its algorithm.
func (u *UserSeed) checkCredentials() error {
	if u.Password != "" && u.PasswordHash != "" {
		return errors.New("password and password_hash are both set; keep one")
	}
	if u.PasswordHash != "" && !store.ValidHash(u.PasswordHash) {
		return errors.New("password_hash is not a stored password hash (pbkdf2-sha256$iterations$salt$key)")
	}
	if u.CIBAUserCode != "" && u.CIBAUserCodeHash != "" {
		return errors.New("ciba_user_code and ciba_user_code_hash are both set; keep one")
	}
	if u.CIBAUserCodeHash != "" && !store.ValidHash(u.CIBAUserCodeHash) {
		return errors.New("ciba_user_code_hash is not a stored hash (pbkdf2-sha256$iterations$salt$key)")
	}
	ids := map[string]bool{}
	for _, p := range u.Passkeys {
		if err := p.check(); err != nil || ids[p.ID] {
			if err == nil {
				err = errors.New("appears twice")
			}
			return fmt.Errorf("passkey %q: %w", p.ID, err)
		}
		ids[p.ID] = true
	}
	return nil
}

// check refuses a passkey seed without an ID or whose public key does not
// parse as PKIX or does not fit its COSE algorithm (ES256, RS256, EdDSA:
// the ones the WebAuthn verifier supports).
func (p PasskeySeed) check() error {
	if p.ID == "" {
		return errors.New("id is required")
	}
	key, err := x509.ParsePKIXPublicKey(p.PublicKey)
	if err != nil {
		return errors.New("public_key is not a PKIX public key (base64 DER)")
	}
	ok := false
	switch p.Alg {
	case -7:
		_, ok = key.(*ecdsa.PublicKey)
	case -257:
		_, ok = key.(*rsa.PublicKey)
	case -8:
		_, ok = key.(ed25519.PublicKey)
	}
	if !ok {
		return fmt.Errorf("alg %d does not fit the key (ES256 -7, RS256 -257, EdDSA -8)", p.Alg)
	}
	return nil
}
