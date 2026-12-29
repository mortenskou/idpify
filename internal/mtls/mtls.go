// Package mtls holds what mutual TLS client authentication (RFC 8705)
// needs and the standard library lacks: RFC 4514 distinguished names,
// matching a certificate to a client's registered subject, and the
// x5t#S256 thumbprint.
package mtls

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// DN is a distinguished name in RFC 4514 order: the most specific RDN
// (usually the CN) first, the reverse of the certificate's encoding.
type DN []RDN

// RDN is one relative distinguished name: one or more attribute values,
// compared as a set.
type RDN []ATV

// ATV is one attribute type and value.
type ATV struct {
	Type  asn1.ObjectIdentifier
	Value string
}

// shortNames are the attribute types RFC 4514 and common tools write by
// name, looked up without regard to case.
var shortNames = map[string]asn1.ObjectIdentifier{
	"CN":           {2, 5, 4, 3},
	"SERIALNUMBER": {2, 5, 4, 5},
	"C":            {2, 5, 4, 6},
	"L":            {2, 5, 4, 7},
	"ST":           {2, 5, 4, 8},
	"STREET":       {2, 5, 4, 9},
	"O":            {2, 5, 4, 10},
	"OU":           {2, 5, 4, 11},
	"DC":           {0, 9, 2342, 19200300, 100, 1, 25},
	"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
	"EMAILADDRESS": {1, 2, 840, 113549, 1, 9, 1},
	"E":            {1, 2, 840, 113549, 1, 9, 1},
}

// ParseDN reads an RFC 4514 string: RDNs separated by "," (or ";"),
// attribute values within an RDN by "+", each "type=value". A type is a
// known short name or a dotted OID. Spaces around separators and "=" are
// ignored; a value's other spaces are kept, and "\" escapes a special
// character or starts a two-digit hex byte of the UTF-8 value. Values in
// "#hex" form are not supported. Errors name the rule.
func ParseDN(s string) (DN, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("the distinguished name is empty")
	}
	p := dnParser{s: s}
	var dn DN
	var rdn RDN
	for {
		atv, err := p.atv()
		if err != nil {
			return nil, err
		}
		rdn = append(rdn, atv)
		if p.i == len(p.s) {
			return append(dn, rdn), nil
		}
		switch p.s[p.i] {
		case '+':
		case ',', ';':
			dn, rdn = append(dn, rdn), nil
		}
		p.i++
	}
}

type dnParser struct {
	s string
	i int
}

func (p *dnParser) skipSpaces() {
	for p.i < len(p.s) && p.s[p.i] == ' ' {
		p.i++
	}
}

func (p *dnParser) atv() (ATV, error) {
	p.skipSpaces()
	start := p.i
	for p.i < len(p.s) && p.s[p.i] != '=' && !strings.ContainsRune(",;+", rune(p.s[p.i])) {
		p.i++
	}
	if p.i == len(p.s) || p.s[p.i] != '=' {
		return ATV{}, fmt.Errorf("%q is not type=value", strings.TrimSpace(p.s[start:p.i]))
	}
	typ, err := attrType(strings.TrimSpace(p.s[start:p.i]))
	if err != nil {
		return ATV{}, err
	}
	p.i++ // '='
	p.skipSpaces()
	if p.i < len(p.s) && p.s[p.i] == '#' {
		return ATV{}, errors.New("values in #hex form are not supported; write the value as text")
	}
	var b []byte
	keep := 0 // length of b up to its last escaped or non-space byte
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == ',' || c == ';' || c == '+':
			goto done
		case c == '\\':
			if p.i+1 == len(p.s) {
				return ATV{}, errors.New("the name ends in a lone \\")
			}
			n := p.s[p.i+1]
			if strings.IndexByte(` "#+,;<=>\`, n) >= 0 {
				b = append(b, n)
				p.i += 2
			} else {
				if p.i+2 >= len(p.s) {
					return ATV{}, fmt.Errorf("\\%c is not an escape: use \\ before a special character or two hex digits", n)
				}
				v, err := strconv.ParseUint(p.s[p.i+1:p.i+3], 16, 8)
				if err != nil {
					return ATV{}, fmt.Errorf("\\%s is not an escape: use \\ before a special character or two hex digits", p.s[p.i+1:p.i+3])
				}
				b = append(b, byte(v))
				p.i += 3
			}
			keep = len(b)
		case c == '"' || c == '<' || c == '>' || c == 0:
			return ATV{}, fmt.Errorf("the character %q must be escaped with \\", c)
		default:
			b = append(b, c)
			if c != ' ' {
				keep = len(b)
			}
			p.i++
		}
	}
done:
	b = b[:keep]
	if len(b) == 0 {
		return ATV{}, errors.New("an attribute value is empty")
	}
	if !utf8.Valid(b) {
		return ATV{}, errors.New("an attribute value is not valid UTF-8")
	}
	if p.i < len(p.s) && strings.TrimSpace(p.s[p.i+1:]) == "" {
		return ATV{}, errors.New("the name ends in a separator")
	}
	return ATV{Type: typ, Value: string(b)}, nil
}

// attrType reads a short name or a dotted OID.
func attrType(t string) (asn1.ObjectIdentifier, error) {
	if t == "" {
		return nil, errors.New("an attribute type is missing before =")
	}
	if oid, ok := shortNames[strings.ToUpper(t)]; ok {
		return oid, nil
	}
	parts := strings.Split(t, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("unknown attribute type %q; use CN, O, OU, C, L, ST, STREET, DC, UID, SERIALNUMBER, EMAILADDRESS or a dotted OID", t)
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || (len(p) > 1 && p[0] == '0') {
			return nil, fmt.Errorf("attribute type %q is not a dotted OID", t)
		}
		oid[i] = n
	}
	return oid, nil
}

// SubjectMatches reports whether the certificate's subject is dn: the
// same RDNs in the same order, each the same set of types and values,
// values compared exactly.
func SubjectMatches(c *x509.Certificate, dn DN) bool {
	var seq pkix.RDNSequence
	if rest, err := asn1.Unmarshal(c.RawSubject, &seq); err != nil || len(rest) != 0 || len(seq) != len(dn) {
		return false
	}
	for i, want := range dn {
		got := seq[len(seq)-1-i]
		if len(got) != len(want) {
			return false
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(g pkix.AttributeTypeAndValue) bool {
				v, ok := g.Value.(string)
				return ok && g.Type.Equal(w.Type) && v == w.Value
			}) {
				return false
			}
		}
	}
	return true
}

// SAN kinds, as the tls_client_auth_san_* settings name them.
const (
	SANDNS   = "dns"
	SANURI   = "uri"
	SANIP    = "ip"
	SANEmail = "email"
)

// SANMatches reports whether one of the certificate's subject
// alternative names of the kind is value: DNS names without regard to
// case, IP addresses as addresses, URIs and email addresses exactly.
func SANMatches(c *x509.Certificate, kind, value string) bool {
	switch kind {
	case SANDNS:
		return slices.ContainsFunc(c.DNSNames, func(n string) bool { return strings.EqualFold(n, value) })
	case SANURI:
		return slices.ContainsFunc(c.URIs, func(u *url.URL) bool { return u.String() == value })
	case SANIP:
		want, err := netip.ParseAddr(value)
		if err != nil {
			return false
		}
		return slices.ContainsFunc(c.IPAddresses, func(ip net.IP) bool {
			a, ok := netip.AddrFromSlice(ip)
			return ok && a.Unmap() == want.Unmap()
		})
	case SANEmail:
		return slices.Contains(c.EmailAddresses, value)
	}
	return false
}

// Thumbprint is the certificate's x5t#S256: the base64url SHA-256 of its
// DER encoding (RFC 8705 section 3.1).
func Thumbprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}
