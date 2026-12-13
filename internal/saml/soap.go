package saml

// The SAML SOAP binding (SAML Bindings 3.2) for Single Logout: a SOAP 1.1
// envelope whose Body holds one LogoutRequest or LogoutResponse. This is not
// a general SOAP stack.
//
// Building: the message is signed as its own root first, then wrapped. The
// envelope only adds ancestors, and exc-c14n does not pull an ancestor's
// unused namespaces into the signed element, so the signature still holds.
//
// Parsing: the envelope is parsed once into the namespace-aware tree
// (DTDs refused, prefixes kept). The Body's element is the one whose
// signature is verified and whose fields are read, and every ID in the
// whole envelope must be unique, so a signed copy moved into the Header
// cannot stand in for the element in the Body.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
)

// NSSOAP11 is the SOAP 1.1 envelope namespace.
const NSSOAP11 = "http://schemas.xmlsoap.org/soap/envelope/"

// ErrMustUnderstand is returned for a Header entry marked mustUnderstand,
// which this implementation understands none of.
var ErrMustUnderstand = errors.New("saml: the SOAP Header has an entry with mustUnderstand=\"1\"; this IdP processes no SOAP headers, so leave it out")

// SOAPEnvelope wraps a (signed) message in a SOAP 1.1 envelope.
func SOAPEnvelope(body *Node) string {
	return El("soap-env:Envelope").Add(El("soap-env:Body").Add(body)).Canonical()
}

// SOAPFault returns a SOAP 1.1 envelope holding a Fault with the given code
// ("Client", "Server" or "MustUnderstand") and message.
func SOAPFault(code, msg string) string {
	// faultcode and faultstring are unqualified in SOAP 1.1.
	return El("soap-env:Envelope").Add(El("soap-env:Body").Add(El("soap-env:Fault").Add(
		El("faultcode").T("soap-env:"+code),
		El("faultstring").T(msg),
	))).Canonical()
}

// SOAPMessage is a parsed SOAP 1.1 envelope.
type SOAPMessage struct {
	root, body *xnode
}

// ParseSOAP parses a SOAP 1.1 envelope with exactly one element in its Body.
// A Header entry with mustUnderstand set gives ErrMustUnderstand; other
// Header entries are ignored.
func ParseSOAP(data []byte) (*SOAPMessage, error) {
	root, err := parseTree(data)
	if err != nil {
		return nil, err
	}
	if root.local != "Envelope" || root.uri() != NSSOAP11 {
		return nil, fmt.Errorf("saml: the message is not a SOAP 1.1 Envelope (found {%s}%s); wrap the LogoutRequest in a %s Envelope and Body", root.uri(), root.local, NSSOAP11)
	}
	if id := duplicateID(root); id != "" {
		return nil, fmt.Errorf("saml: ID %q appears %d times (possible signature wrapping)", id, countID(root, id))
	}
	headers := root.elems(NSSOAP11, "Header")
	if len(headers) > 1 {
		return nil, errors.New("saml: the SOAP Envelope has more than one Header")
	}
	for _, h := range headers {
		for _, e := range h.children {
			if e.kind == nElem && mustUnderstand(e) {
				return nil, ErrMustUnderstand
			}
		}
	}
	bodies := root.elems(NSSOAP11, "Body")
	if len(bodies) != 1 {
		return nil, fmt.Errorf("saml: the SOAP Envelope must have exactly one Body, found %d", len(bodies))
	}
	var child *xnode
	n := 0
	for _, c := range bodies[0].children {
		switch c.kind {
		case nElem:
			child = c
			n++
		case nText:
			if strings.TrimSpace(c.text) != "" {
				return nil, errors.New("saml: the SOAP Body contains text; it must hold only the message element")
			}
		}
	}
	if n != 1 {
		return nil, fmt.Errorf("saml: the SOAP Body must hold exactly one element, found %d", n)
	}
	return &SOAPMessage{root: root, body: child}, nil
}

// mustUnderstand reports whether a Header entry carries SOAP 1.1's
// mustUnderstand="1" (or "true").
func mustUnderstand(e *xnode) bool {
	for _, a := range e.attrs {
		if a.local != "mustUnderstand" || a.prefix == "" {
			continue
		}
		if u, _ := e.lookupNS(a.prefix); u != NSSOAP11 {
			continue
		}
		switch strings.TrimSpace(a.value) {
		case "1", "true":
			return true
		}
	}
	return false
}

// duplicateID returns an ID/Id/id value that appears more than once in the
// document, or "".
func duplicateID(root *xnode) string {
	seen := map[string]bool{}
	dup := ""
	var walk func(*xnode)
	walk = func(n *xnode) {
		if n.kind != nElem || dup != "" {
			return
		}
		for _, a := range n.attrs {
			if a.local == "ID" || a.local == "Id" || a.local == "id" {
				if seen[a.value] {
					dup = a.value
					return
				}
				seen[a.value] = true
			}
		}
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(root)
	return dup
}

// BodyElement returns the namespace and local name of the Body's element.
func (m *SOAPMessage) BodyElement() (ns, local string) { return m.body.uri(), m.body.local }

// Fault returns a SOAP Fault's code (without prefix) and message, or empty
// strings when the Body holds no Fault.
func (m *SOAPMessage) Fault() (code, msg string) {
	if m.body.local != "Fault" || m.body.uri() != NSSOAP11 {
		return "", ""
	}
	for _, c := range m.body.children {
		if c.kind != nElem || c.uri() != "" {
			continue
		}
		switch c.local {
		case "faultcode":
			code = strings.TrimSpace(c.textContent())
			if _, after, ok := strings.Cut(code, ":"); ok {
				code = after
			}
		case "faultstring":
			msg = c.textContent()
		}
	}
	return code, msg
}

// VerifySignature checks the enveloped signature on the Body's element
// against cert, with the same rules as VerifyXMLSignature: a direct child
// of that element, referencing its ID, which is unique in the envelope. It
// returns ErrNotSigned when there is none.
func (m *SOAPMessage) VerifySignature(cert *x509.Certificate) error {
	return verifyEnveloped(m.root, m.body, cert)
}

// LogoutRequest reads the Body's LogoutRequest: the element VerifySignature
// checks.
func (m *SOAPMessage) LogoutRequest() (*LogoutRequest, error) { return logoutRequestFromNode(m.body) }

// LogoutResponse reads the Body's LogoutResponse: the element
// VerifySignature checks.
func (m *SOAPMessage) LogoutResponse() (*LogoutResponse, error) {
	return logoutResponseFromNode(m.body)
}
