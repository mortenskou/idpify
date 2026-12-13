package server

import (
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

// nameUUID returns the RFC 9562 name-based (version 5, SHA-1) UUID of name
// in the namespace given as a UUID string. It is used for Entra object IDs.
func nameUUID(namespace, name string) string {
	ns, _ := hex.DecodeString(strings.ReplaceAll(namespace, "-", ""))
	h := sha1.New()
	h.Write(ns)
	h.Write([]byte(name))
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50 // version 5
	b[8] = b[8]&0x3f | 0x80 // RFC 9562 variant
	return formatUUID(b)
}

func formatUUID(b []byte) string {
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// objectID is the Entra oid for an IdPify ID: the ID itself when it is a
// GUID, in lower case, otherwise a name-based UUID in the tenant's
// namespace, so it is stable whenever the ID is.
func objectID(tenant, id string) string {
	if isGUID(id) {
		return strings.ToLower(id)
	}
	return nameUUID(tenant, id)
}

func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return false
			}
		}
	}
	return true
}

// randomUUID returns a random (version 4) UUID.
func randomUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40 // version 4
	b[8] = b[8]&0x3f | 0x80 // RFC 9562 variant
	return formatUUID(b)
}
