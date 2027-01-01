package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Second-level statuses: not every SP confirmed logout; a request refused.
const (
	StatusPartialLogout = "urn:oasis:names:tc:SAML:2.0:status:PartialLogout"
	StatusRequestDenied = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"
)

// LogoutRequest is the subset of samlp:LogoutRequest the IdP uses.
type LogoutRequest struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutRequest"`
	ID           string   `xml:"ID,attr"`
	Version      string   `xml:"Version,attr"`
	Destination  string   `xml:"Destination,attr"`
	NotOnOrAfter string   `xml:"NotOnOrAfter,attr"`
	Issuer       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameID       struct {
		Format string `xml:"Format,attr"`
		Value  string `xml:",chardata"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion NameID"`
	SessionIndexes []string `xml:"urn:oasis:names:tc:SAML:2.0:protocol SessionIndex"`
	// encryptedID is the request's saml:EncryptedID, read from the same
	// bytes; DecryptNameID turns it into NameID.
	encryptedID *xnode
}

// LogoutResponse is the subset of samlp:LogoutResponse the IdP uses.
type LogoutResponse struct {
	XMLName      xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol LogoutResponse"`
	ID           string   `xml:"ID,attr"`
	InResponseTo string   `xml:"InResponseTo,attr"`
	Issuer       string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	Status       struct {
		Code struct {
			Value string `xml:"Value,attr"`
			// Second is the nested (second-level) status code, if any.
			Second string `xml:"-"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:protocol StatusCode"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol Status"`
}

func safeXML(data []byte) error {
	if bytes.Contains(data, []byte("<!DOCTYPE")) || bytes.Contains(data, []byte("<!ENTITY")) {
		return errors.New("saml: DTDs are not allowed")
	}
	return nil
}

// ParseLogoutRequest parses a LogoutRequest.
func ParseLogoutRequest(data []byte) (*LogoutRequest, error) {
	if err := safeXML(data); err != nil {
		return nil, err
	}
	root, err := parseTree(data)
	if err != nil {
		return nil, fmt.Errorf("saml: invalid LogoutRequest: %w", err)
	}
	return logoutRequestFromNode(root)
}

// logoutRequestFromNode reads a LogoutRequest from the element that was (or
// will be) verified, so the fields used are the ones that were signed.
func logoutRequestFromNode(n *xnode) (*LogoutRequest, error) {
	if n.local != "LogoutRequest" || n.uri() != NSProtocol {
		return nil, fmt.Errorf("saml: invalid LogoutRequest: expected samlp:LogoutRequest, found {%s}%s", n.uri(), n.local)
	}
	r := LogoutRequest{XMLName: xml.Name{Space: NSProtocol, Local: "LogoutRequest"}}
	r.ID, _ = n.attr("ID")
	r.Version, _ = n.attr("Version")
	r.Destination, _ = n.attr("Destination")
	r.NotOnOrAfter, _ = n.attr("NotOnOrAfter")
	r.Issuer = firstText(n, NSAssertion, "Issuer")
	for _, si := range n.elems(NSProtocol, "SessionIndex") {
		r.SessionIndexes = append(r.SessionIndexes, si.textContent())
	}
	if r.ID == "" || r.Issuer == "" {
		return nil, errors.New("saml: LogoutRequest needs ID and Issuer")
	}
	if err := checkRequestID("LogoutRequest", r.ID); err != nil {
		return nil, err
	}
	// The subject: exactly one NameID or one EncryptedID.
	ids, encIDs := n.elems(NSAssertion, "NameID"), n.elems(NSAssertion, "EncryptedID")
	switch {
	case len(ids) > 0 && len(encIDs) > 0:
		return nil, errors.New("saml: LogoutRequest carries both a NameID and an EncryptedID; send one")
	case len(ids) > 1 || len(encIDs) > 1:
		return nil, errors.New("saml: LogoutRequest names more than one subject")
	case len(ids) == 0 && len(encIDs) == 0:
		return nil, errors.New("saml: LogoutRequest needs a NameID or an EncryptedID")
	case len(encIDs) == 1:
		r.encryptedID = encIDs[0]
	default:
		r.NameID.Format, _ = ids[0].attr("Format")
		r.NameID.Value = strings.TrimSpace(ids[0].textContent())
	}
	if r.NotOnOrAfter != "" {
		t, err := parseDateTime(r.NotOnOrAfter)
		if err != nil {
			return nil, errors.New("saml: LogoutRequest's NotOnOrAfter is not an xs:dateTime")
		}
		if time.Now().After(t.Add(time.Minute)) {
			return nil, errors.New("saml: LogoutRequest has expired")
		}
	}
	return &r, nil
}

// ParseLogoutResponse parses a LogoutResponse.
func ParseLogoutResponse(data []byte) (*LogoutResponse, error) {
	if err := safeXML(data); err != nil {
		return nil, err
	}
	root, err := parseTree(data)
	if err != nil {
		return nil, fmt.Errorf("saml: invalid LogoutResponse: %w", err)
	}
	return logoutResponseFromNode(root)
}

// logoutResponseFromNode reads a LogoutResponse from the element that was
// (or will be) verified.
func logoutResponseFromNode(n *xnode) (*LogoutResponse, error) {
	if n.local != "LogoutResponse" || n.uri() != NSProtocol {
		return nil, fmt.Errorf("saml: invalid LogoutResponse: expected samlp:LogoutResponse, found {%s}%s", n.uri(), n.local)
	}
	r := LogoutResponse{XMLName: xml.Name{Space: NSProtocol, Local: "LogoutResponse"}}
	r.ID, _ = n.attr("ID")
	r.InResponseTo, _ = n.attr("InResponseTo")
	r.Issuer = firstText(n, NSAssertion, "Issuer")
	if st := n.elems(NSProtocol, "Status"); len(st) > 0 {
		if code := st[0].elems(NSProtocol, "StatusCode"); len(code) > 0 {
			r.Status.Code.Value, _ = code[0].attr("Value")
			if second := code[0].elems(NSProtocol, "StatusCode"); len(second) > 0 {
				r.Status.Code.Second, _ = second[0].attr("Value")
			}
		}
	}
	return &r, nil
}

// firstText returns the trimmed text of n's first child element ns:local.
func firstText(n *xnode, ns, local string) string {
	if e := n.elems(ns, local); len(e) > 0 {
		return strings.TrimSpace(e[0].textContent())
	}
	return ""
}

// BuildLogoutRequest creates an (unsigned) LogoutRequest from the IdP,
// issued at now.
func BuildLogoutRequest(issuer, destination, nameID, format, sessionIndex string, now time.Time) *Node {
	n := El("samlp:LogoutRequest", "ID", NewID(), "Version", "2.0", "IssueInstant", Instant(now),
		"Destination", destination, "NotOnOrAfter", Instant(now.Add(5*time.Minute))).Add(
		El("saml:Issuer").T(issuer),
		El("saml:NameID", "Format", format).T(nameID),
	)
	if sessionIndex != "" {
		n.Add(El("samlp:SessionIndex").T(sessionIndex))
	}
	return n
}

// EncryptNameID replaces the saml:NameID child of a message built here (a
// LogoutRequest) with a saml:EncryptedID holding it, encrypted for enc.
func EncryptNameID(msg *Node, enc Encryption) error {
	for i, c := range msg.Children {
		if c.Name == "saml:NameID" {
			e, err := encryptElement(c, "saml:EncryptedID", enc)
			if err != nil {
				return err
			}
			msg.Children[i] = e
			return nil
		}
	}
	return errors.New("saml: message has no NameID to encrypt")
}

// BuildLogoutResponse creates an (unsigned) LogoutResponse from the IdP,
// issued at now.
func BuildLogoutResponse(issuer, destination, inResponseTo, top, second string, now time.Time) *Node {
	code := El("samlp:StatusCode", "Value", top)
	if second != "" {
		code.Add(El("samlp:StatusCode", "Value", second))
	}
	n := El("samlp:LogoutResponse", "ID", NewID(), "Version", "2.0", "IssueInstant", Instant(now))
	if destination != "" { // none over SOAP: the answer is the HTTP response
		n.Attrs = append(n.Attrs, Attr{"Destination", destination})
	}
	if inResponseTo != "" {
		n.Attrs = append(n.Attrs, Attr{"InResponseTo", inResponseTo})
	}
	return n.Add(El("saml:Issuer").T(issuer), El("samlp:Status").Add(code))
}

// RedirectURL encodes a message for the HTTP-Redirect binding and signs the
// query string with RSA-SHA256. param is "SAMLRequest" or "SAMLResponse".
func RedirectURL(endpoint, param, message, relayState string, key *rsa.PrivateKey) (string, error) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		return "", err
	}
	w.Write([]byte(message))
	w.Close()
	q := param + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(buf.Bytes()))
	if relayState != "" {
		q += "&RelayState=" + url.QueryEscape(relayState)
	}
	q += "&SigAlg=" + url.QueryEscape(AlgRSASHA256)
	d := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
	if err != nil {
		return "", err
	}
	q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	return endpoint + sep + q, nil
}

// parseDateTime reads an xs:dateTime: RFC 3339, or without a zone, which
// SAML's times are meant to be in UTC (SAML Core 1.3.3). Fractional
// seconds are allowed in both.
func parseDateTime(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02T15:04:05.999999999", v)
}
