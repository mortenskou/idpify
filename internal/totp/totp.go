// Package totp implements RFC 6238 time-based one-time passwords (SHA-1,
// 6 digits, 30 second steps), compatible with common authenticator apps.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	Period = 30
	Digits = 6
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160-bit secret, base32 encoded without padding.
func NewSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return enc.EncodeToString(b)
}

// DecodeSecret accepts base32 with or without padding, spaces or lowercase.
func DecodeSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	s = strings.TrimRight(s, "=")
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil, errors.New("totp: secret is not valid base32")
	}
	if len(b) < 10 {
		return nil, errors.New("totp: secret too short")
	}
	return b, nil
}

// CodeAt returns the code for a given time step counter.
func CodeAt(secret []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range Digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", Digits, v%mod)
}

// Counter returns the time step for t.
func Counter(t time.Time) int64 { return t.Unix() / Period }

// Code returns the current code for a base32 secret.
func Code(secretB32 string, t time.Time) (string, error) {
	secret, err := DecodeSecret(secretB32)
	if err != nil {
		return "", err
	}
	return CodeAt(secret, Counter(t)), nil
}

// Validate checks code against the steps within ±skew of t. Steps at or before
// lastUsed are rejected to prevent replay. It returns the matched step.
func Validate(secretB32, code string, t time.Time, skew int, lastUsed int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != Digits {
		return 0, false
	}
	secret, err := DecodeSecret(secretB32)
	if err != nil {
		return 0, false
	}
	now := Counter(t)
	for d := -skew; d <= skew; d++ {
		c := now + int64(d)
		if c <= lastUsed {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(CodeAt(secret, c)), []byte(code)) == 1 {
			return c, true
		}
	}
	return 0, false
}

// URI builds an otpauth:// provisioning URI.
func URI(issuer, account, secretB32 string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secretB32)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(Period))
	return "otpauth://totp/" + label + "?" + q.Encode()
}
