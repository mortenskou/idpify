package jose

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
)

// JWE key management and content encryption algorithms (RFC 7518), for
// ID tokens encrypted to a client's key. RSA1_5 is left out on purpose
// (padding oracle), as are the ECDH-ES family and AES key wrap.
const (
	JWERSAOAEP    = "RSA-OAEP"
	JWERSAOAEP256 = "RSA-OAEP-256"

	EncA128CBCHS256 = "A128CBC-HS256"
	EncA256CBCHS512 = "A256CBC-HS512"
	EncA128GCM      = "A128GCM"
	EncA256GCM      = "A256GCM"
)

// JWEAlgs and JWEEncs are the supported values, in discovery's order.
var (
	JWEAlgs = []string{JWERSAOAEP, JWERSAOAEP256}
	JWEEncs = []string{EncA128CBCHS256, EncA256CBCHS512, EncA128GCM, EncA256GCM}
)

// encSpec describes a content encryption algorithm: the content key's
// length, the IV's, and for the CBC family the HMAC hash.
type encSpec struct {
	keyLen, ivLen int
	mac           func() hash.Hash // nil for GCM
}

var encSpecs = map[string]encSpec{
	EncA128CBCHS256: {32, 16, sha256.New},
	EncA256CBCHS512: {64, 16, sha512.New},
	EncA128GCM:      {16, 12, nil},
	EncA256GCM:      {32, 12, nil},
}

func oaepHash(alg string) (hash.Hash, error) {
	switch alg {
	case JWERSAOAEP:
		return sha1.New(), nil
	case JWERSAOAEP256:
		return sha256.New(), nil
	}
	return nil, fmt.Errorf("jwe: key management algorithm %q is not supported; use %s", alg, strings.Join(JWEAlgs, " or "))
}

// EncryptJWE encrypts plaintext to key as a compact JWE (RFC 7516) with a
// fresh content key and IV. kid and cty go in the protected header when
// not empty (cty "JWT" for a nested, signed token).
func EncryptJWE(plaintext []byte, key *rsa.PublicKey, kid, alg, enc, cty string) (string, error) {
	h, err := oaepHash(alg)
	if err != nil {
		return "", err
	}
	spec, ok := encSpecs[enc]
	if !ok {
		return "", fmt.Errorf("jwe: content encryption %q is not supported; use one of %s", enc, strings.Join(JWEEncs, ", "))
	}
	hdr := map[string]string{"alg": alg, "enc": enc}
	if kid != "" {
		hdr["kid"] = kid
	}
	if cty != "" {
		hdr["cty"] = cty
	}
	hb, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	cek, iv := make([]byte, spec.keyLen), make([]byte, spec.ivLen)
	if _, err := rand.Read(cek); err != nil {
		return "", err
	}
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	wrapped, err := rsa.EncryptOAEP(h, rand.Reader, key, cek, nil)
	if err != nil {
		return "", fmt.Errorf("jwe: wrapping the content key: %w", err)
	}
	protected := b64.EncodeToString(hb)
	ct, tag, err := sealContent(enc, cek, iv, plaintext, []byte(protected))
	if err != nil {
		return "", err
	}
	return strings.Join([]string{protected, b64.EncodeToString(wrapped), b64.EncodeToString(iv), b64.EncodeToString(ct), b64.EncodeToString(tag)}, "."), nil
}

// DecryptJWE reverses EncryptJWE with the recipient's private key. IdPify
// never decrypts what it receives; this is for tests.
func DecryptJWE(token string, key *rsa.PrivateKey) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 5 {
		return nil, errors.New("jwe: not five parts")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("jwe: bad header encoding")
	}
	var hdr map[string]any
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, errors.New("jwe: bad header")
	}
	alg, _ := hdr["alg"].(string)
	enc, _ := hdr["enc"].(string)
	h, err := oaepHash(alg)
	if err != nil {
		return nil, err
	}
	if _, ok := encSpecs[enc]; !ok {
		return nil, fmt.Errorf("jwe: content encryption %q is not supported", enc)
	}
	var raw [4][]byte
	for i := range raw {
		if raw[i], err = b64.DecodeString(parts[i+1]); err != nil {
			return nil, errors.New("jwe: bad encoding")
		}
	}
	cek, err := rsa.DecryptOAEP(h, nil, key, raw[0], nil)
	if err != nil || len(cek) != encSpecs[enc].keyLen {
		return nil, errors.New("jwe: the content key does not unwrap")
	}
	return openContent(enc, cek, raw[1], raw[2], []byte(parts[0]), raw[3])
}

// sealContent encrypts with the content key (RFC 7518 sections 5.2 and
// 5.3) and returns the ciphertext and the authentication tag.
func sealContent(enc string, key, iv, plaintext, aad []byte) (ct, tag []byte, err error) {
	spec, ok := encSpecs[enc]
	if !ok || len(key) != spec.keyLen || len(iv) != spec.ivLen {
		return nil, nil, fmt.Errorf("jwe: bad %s key or IV", enc)
	}
	if spec.mac == nil {
		gcm, err := newGCM(key)
		if err != nil {
			return nil, nil, err
		}
		out := gcm.Seal(nil, iv, plaintext, aad)
		n := len(out) - gcm.Overhead()
		return out[:n], out[n:], nil
	}
	macKey, encKey := key[:len(key)/2], key[len(key)/2:]
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, nil, err
	}
	pad := aes.BlockSize - len(plaintext)%aes.BlockSize
	ct = append(slices.Clone(plaintext), repeatByte(pad, byte(pad))...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, ct)
	return ct, cbcTag(spec, macKey, aad, iv, ct), nil
}

// openContent checks the tag and decrypts; every failure is one error.
func openContent(enc string, key, iv, ct, aad, tag []byte) ([]byte, error) {
	fail := errors.New("jwe: decryption failed")
	spec, ok := encSpecs[enc]
	if !ok || len(key) != spec.keyLen || len(iv) != spec.ivLen {
		return nil, fail
	}
	if spec.mac == nil {
		gcm, err := newGCM(key)
		if err != nil {
			return nil, fail
		}
		out, err := gcm.Open(nil, iv, append(slices.Clone(ct), tag...), aad)
		if err != nil {
			return nil, fail
		}
		return out, nil
	}
	macKey, encKey := key[:len(key)/2], key[len(key)/2:]
	if subtle.ConstantTimeCompare(cbcTag(spec, macKey, aad, iv, ct), tag) != 1 || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, fail
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, fail
	}
	out := slices.Clone(ct)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, out)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize {
		return nil, fail
	}
	for _, b := range out[len(out)-pad:] {
		if int(b) != pad {
			return nil, fail
		}
	}
	return out[:len(out)-pad], nil
}

// cbcTag is the first half of HMAC(MAC key, AAD || IV || ciphertext ||
// AL), AL the AAD's length in bits as a 64-bit big-endian number.
func cbcTag(spec encSpec, macKey, aad, iv, ct []byte) []byte {
	m := hmac.New(spec.mac, macKey)
	m.Write(aad)
	m.Write(iv)
	m.Write(ct)
	var al [8]byte
	binary.BigEndian.PutUint64(al[:], uint64(len(aad))*8)
	m.Write(al[:])
	return m.Sum(nil)[:len(macKey)]
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func repeatByte(n int, b byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
