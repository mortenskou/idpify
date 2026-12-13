package saml

// Decryption of saml:EncryptedID in LogoutRequests that service providers
// send us, encrypted to the IdP's certificate. This is deliberately not a
// general XML Encryption implementation: one EncryptedData holding an
// Element, its EncryptedKey inside EncryptedData/ds:KeyInfo or next to it
// in the EncryptedID, and only the algorithms the IdP itself produces.

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	NSXMLEnc   = "http://www.w3.org/2001/04/xmlenc#"
	NSXMLEnc11 = "http://www.w3.org/2009/xmlenc11#"
	MGF1SHA1   = "http://www.w3.org/2009/xmlenc11#mgf1sha1"
)

// DecryptError is every failure from unwrapping the content key onwards:
// key transport, authentication tag, padding, lengths, and a plaintext that
// is not one well-formed saml:NameID. They all have the same message, so the
// endpoint does not tell an attacker which step failed: AES-CBC is
// malleable, and telling a padding error from an XML error from a wrong
// element is what the known attacks on XML Encryption feed on. Unwrap gives
// the reason, for the server log.
type DecryptError struct{ reason error }

func (e *DecryptError) Error() string { return "saml: could not decrypt the NameID" }
func (e *DecryptError) Unwrap() error { return e.reason }

func decryptFailed(format string, args ...any) error {
	return &DecryptError{fmt.Errorf(format, args...)}
}

var contentKeyLen = map[string]int{EncAES128GCM: 16, EncAES256GCM: 32, EncAES128CBC: 16, EncAES256CBC: 32}

func accepted(list [][2]string) string {
	var out []string
	for _, a := range list {
		out = append(out, a[0])
	}
	return strings.Join(out, ", ")
}

// HasEncryptedID reports whether the request names its subject with an
// EncryptedID, which DecryptNameID must turn into the NameID.
func (r *LogoutRequest) HasEncryptedID() bool { return r.encryptedID != nil }

// DecryptNameID decrypts the request's EncryptedID with the first of keys
// that can unwrap its content key (the IdP's current key, then the previous
// one after a rotation) and sets NameID from the result. Call it only after
// the request's signature was checked. Without an EncryptedID it does
// nothing.
func (r *LogoutRequest) DecryptNameID(keys ...*rsa.PrivateKey) error {
	if r.encryptedID == nil {
		return nil
	}
	plain, err := decryptEncryptedID(r.encryptedID, keys)
	if err != nil {
		return err
	}
	root, err := parseTree(plain)
	if err != nil {
		return decryptFailed("decrypted EncryptedID: %w", err)
	}
	if root.local != "NameID" || root.uri() != NSAssertion {
		return decryptFailed("decrypted EncryptedID is not a saml:NameID but {%s}%s", root.uri(), root.local)
	}
	for _, c := range root.children {
		if c.kind == nElem {
			return decryptFailed("decrypted EncryptedID is not a saml:NameID: it has child elements")
		}
	}
	value := strings.TrimSpace(root.textContent())
	if value == "" {
		return decryptFailed("decrypted NameID is empty")
	}
	r.NameID.Format, _ = root.attr("Format")
	r.NameID.Value = value
	return nil
}

// decryptEncryptedID returns the plaintext of a saml:EncryptedID.
func decryptEncryptedID(eid *xnode, keys []*rsa.PrivateKey) ([]byte, error) {
	data, err := eid.one(NSXMLEnc, "EncryptedData")
	if err != nil {
		return nil, fmt.Errorf("saml: EncryptedID needs exactly one EncryptedData: %w", err)
	}
	if typ, ok := data.attr("Type"); ok && typ != TypeElement {
		return nil, fmt.Errorf("saml: EncryptedData Type %q is not supported; use %s", typ, TypeElement)
	}
	mNode, err := data.one(NSXMLEnc, "EncryptionMethod")
	if err != nil {
		return nil, err
	}
	method, _ := mNode.attr("Algorithm")
	keyLen, ok := contentKeyLen[method]
	if !ok {
		return nil, fmt.Errorf("saml: unsupported encryption method %q in EncryptedID; accepted: %s", method, accepted(EncryptionMethods))
	}

	// The EncryptedKey: inside EncryptedData/ds:KeyInfo, or a sibling of
	// EncryptedData (OpenSAML's "peer" placement). Exactly one in all.
	var encKeys []*xnode
	for _, ki := range data.elems(NSDSig, "KeyInfo") {
		encKeys = append(encKeys, ki.elems(NSXMLEnc, "EncryptedKey")...)
	}
	encKeys = append(encKeys, eid.elems(NSXMLEnc, "EncryptedKey")...)
	if len(encKeys) != 1 {
		return nil, fmt.Errorf("saml: EncryptedID needs exactly one EncryptedKey, found %d", len(encKeys))
	}
	opts, err := oaepOptions(encKeys[0])
	if err != nil {
		return nil, err
	}
	wrapped, err := cipherValue(encKeys[0])
	if err != nil {
		return nil, err
	}
	ct, err := cipherValue(data)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k == nil {
			continue
		}
		key, err := k.Decrypt(nil, wrapped, opts)
		if err != nil || len(key) != keyLen {
			continue
		}
		plain, err := decryptContent(method, key, ct)
		if err != nil {
			return nil, decryptFailed("content: %w", err)
		}
		return plain, nil
	}
	return nil, decryptFailed("no IdP key unwraps the content key")
}

// oaepOptions reads an EncryptedKey's key transport and its parameters.
func oaepOptions(ek *xnode) (*rsa.OAEPOptions, error) {
	mNode, err := ek.one(NSXMLEnc, "EncryptionMethod")
	if err != nil {
		return nil, err
	}
	alg, _ := mNode.attr("Algorithm")
	if alg != KeyRSAOAEPMGF1P && alg != KeyRSAOAEP11 {
		return nil, fmt.Errorf("saml: unsupported key transport %q in EncryptedID; accepted: %s", alg, accepted(KeyTransports))
	}
	opts := &rsa.OAEPOptions{Hash: crypto.SHA1, MGFHash: crypto.SHA1}
	if dm := mNode.elems(NSDSig, "DigestMethod"); len(dm) > 1 {
		return nil, errors.New("saml: EncryptedKey has more than one DigestMethod")
	} else if len(dm) == 1 {
		d, _ := dm[0].attr("Algorithm")
		switch d {
		case DigestSHA1:
		case DigestSHA256:
			opts.Hash = crypto.SHA256
		default:
			return nil, fmt.Errorf("saml: unsupported OAEP digest %q in EncryptedID; accepted: %s, %s", d, DigestSHA1, DigestSHA256)
		}
	}
	// rsa-oaep-mgf1p always uses MGF1 with SHA-1; xmlenc11#rsa-oaep names
	// its MGF, with MGF1-SHA1 as the default.
	if mgf := mNode.elems(NSXMLEnc11, "MGF"); len(mgf) > 0 {
		if alg != KeyRSAOAEP11 || len(mgf) > 1 {
			return nil, errors.New("saml: an MGF is allowed once, and only with " + KeyRSAOAEP11)
		}
		m, _ := mgf[0].attr("Algorithm")
		switch m {
		case MGF1SHA1:
		case MGF1SHA256:
			opts.MGFHash = crypto.SHA256
		default:
			return nil, fmt.Errorf("saml: unsupported MGF %q in EncryptedID; accepted: %s, %s", m, MGF1SHA1, MGF1SHA256)
		}
	}
	if p := mNode.elems(NSXMLEnc, "OAEPparams"); len(p) > 0 {
		label, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p[0].textContent()), ""))
		if err != nil || len(p) > 1 {
			return nil, errors.New("saml: OAEPparams is not one base64 value")
		}
		opts.Label = label
	}
	return opts, nil
}

// cipherValue returns the decoded CipherData/CipherValue of n.
func cipherValue(n *xnode) ([]byte, error) {
	cd, err := n.one(NSXMLEnc, "CipherData")
	if err != nil {
		return nil, err
	}
	var elems []*xnode
	for _, c := range cd.children {
		if c.kind == nElem {
			elems = append(elems, c)
		}
	}
	if len(elems) != 1 || elems[0].local != "CipherValue" || elems[0].uri() != NSXMLEnc {
		return nil, errors.New("saml: CipherData must hold exactly one CipherValue (CipherReference is not supported)")
	}
	v, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(elems[0].textContent()), ""))
	if err != nil {
		return nil, errors.New("saml: CipherValue is not base64")
	}
	return v, nil
}

// decryptContent reverses encryptData: AES-GCM (IV || ciphertext || tag) or
// AES-CBC (IV || ciphertext, the last plaintext byte giving the padding
// length, the other padding bytes arbitrary as XML Encryption allows).
func decryptContent(method string, key, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	switch method {
	case EncAES128GCM, EncAES256GCM:
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		ns := gcm.NonceSize()
		if len(ct) < ns+gcm.Overhead() {
			return nil, errors.New("saml: ciphertext too short")
		}
		return gcm.Open(nil, ct[:ns], ct[ns:], nil)
	case EncAES128CBC, EncAES256CBC:
		if len(ct) < 2*aes.BlockSize || len(ct)%aes.BlockSize != 0 {
			return nil, errors.New("saml: bad CBC ciphertext length")
		}
		iv, body := ct[:aes.BlockSize], append([]byte(nil), ct[aes.BlockSize:]...)
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(body, body)
		pad := int(body[len(body)-1])
		if pad == 0 || pad > aes.BlockSize {
			return nil, errors.New("saml: bad padding")
		}
		return body[:len(body)-pad], nil
	}
	return nil, fmt.Errorf("saml: unsupported encryption method %q", method)
}
