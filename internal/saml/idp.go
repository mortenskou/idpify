package saml

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// Binding URIs.
const (
	BindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	BindingPOST     = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	BindingSOAP     = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP"
)

// NameID formats.
const (
	NameIDEmail       = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	NameIDUnspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	NameIDPersistent  = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	NameIDTransient   = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
)

// Authentication context classes.
const (
	ACPasswordProtected = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	ACRefedsMFA         = "https://refeds.org/profile/mfa"
	ACUnspecified       = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
)

// Status codes.
const (
	StatusSuccess   = "urn:oasis:names:tc:SAML:2.0:status:Success"
	StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
	StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive"
	StatusAuthnFail = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
)

// NewID returns an XML ID (must not start with a digit).
func NewID() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "_" + hex.EncodeToString(b)
}

// Instant formats a time as xs:dateTime in UTC.
func Instant(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// ---- AuthnRequest parsing ----

// AuthnRequest is the subset of samlp:AuthnRequest the IdP uses.
type AuthnRequest struct {
	XMLName                     xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID                          string   `xml:"ID,attr"`
	Version                     string   `xml:"Version,attr"`
	IssueInstant                string   `xml:"IssueInstant,attr"`
	Destination                 string   `xml:"Destination,attr"`
	AssertionConsumerServiceURL string   `xml:"AssertionConsumerServiceURL,attr"`
	ProtocolBinding             string   `xml:"ProtocolBinding,attr"`
	ForceAuthn                  bool     `xml:"ForceAuthn,attr"`
	IsPassive                   bool     `xml:"IsPassive,attr"`
	Issuer                      string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameIDPolicy                *struct {
		Format      string `xml:"Format,attr"`
		AllowCreate bool   `xml:"AllowCreate,attr"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
	RequestedAuthnContext *struct {
		Comparison string   `xml:"Comparison,attr"`
		ClassRefs  []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextClassRef"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol RequestedAuthnContext"`
	HasXMLSignature bool `xml:"-"`
}

// MaxMessage is the largest SAML message accepted, decoded, on any binding.
const MaxMessage = 256 << 10

// MaxRequestID is the longest request ID accepted, in bytes. IDs are
// xs:ID values with about 128 bits of randomness (SAML Core 1.3.4), so
// real ones are far shorter; the limit keeps what a stored request holds
// small.
const MaxRequestID = 256

func checkRequestID(kind, id string) error {
	if len(id) > MaxRequestID {
		return fmt.Errorf("saml: %s ID is longer than %d bytes; send a short random ID", kind, MaxRequestID)
	}
	return nil
}

// DecodeRedirect decodes a base64 + raw-DEFLATE SAMLRequest (HTTP-Redirect).
func DecodeRedirect(v string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, errors.New("saml: SAMLRequest is not valid base64")
	}
	out, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(raw)), MaxMessage+1))
	if err != nil {
		return nil, errors.New("saml: SAMLRequest is not valid DEFLATE data")
	}
	if len(out) > MaxMessage {
		return nil, errors.New("saml: SAMLRequest too large")
	}
	return out, nil
}

// DecodePOST decodes a base64 SAMLRequest (HTTP-POST).
func DecodePOST(v string) ([]byte, error) {
	out, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil {
		return nil, errors.New("saml: SAMLRequest is not valid base64")
	}
	if len(out) > MaxMessage {
		return nil, errors.New("saml: SAMLRequest too large")
	}
	return out, nil
}

// ParseAuthnRequest parses AuthnRequest XML.
func ParseAuthnRequest(data []byte) (*AuthnRequest, error) {
	if bytes.Contains(data, []byte("<!DOCTYPE")) || bytes.Contains(data, []byte("<!ENTITY")) {
		return nil, errors.New("saml: DTDs are not allowed")
	}
	var req AuthnRequest
	if err := xml.Unmarshal(data, &req); err != nil {
		return nil, fmt.Errorf("saml: invalid AuthnRequest: %w", err)
	}
	if req.ID == "" {
		return nil, errors.New("saml: AuthnRequest has no ID")
	}
	if err := checkRequestID("AuthnRequest", req.ID); err != nil {
		return nil, err
	}
	if req.Version != "2.0" {
		return nil, fmt.Errorf("saml: unsupported version %q", req.Version)
	}
	if strings.TrimSpace(req.Issuer) == "" {
		return nil, errors.New("saml: AuthnRequest has no Issuer")
	}
	req.Issuer = strings.TrimSpace(req.Issuer)
	req.HasXMLSignature = bytes.Contains(data, []byte(NSDSig)) && bytes.Contains(data, []byte("SignatureValue"))
	return &req, nil
}

// RequestsMFA reports whether RequestedAuthnContext asks for multi-factor.
func (r *AuthnRequest) RequestsMFA() bool {
	if r.RequestedAuthnContext == nil {
		return false
	}
	for _, c := range r.RequestedAuthnContext.ClassRefs {
		c = strings.TrimSpace(c)
		if c == ACRefedsMFA || strings.Contains(strings.ToLower(c), "multifactor") ||
			strings.Contains(strings.ToLower(c), "twofactor") || c == "http://schemas.microsoft.com/claims/multipartyauthn" {
			return true
		}
	}
	return false
}

// VerifyRedirectSignature checks an HTTP-Redirect binding signature against
// the raw (still URL-encoded) query string. It returns (false, nil) when the
// request carries no signature.
//
// A signed query must be unambiguous: the caller reads SAMLRequest,
// SAMLResponse and RelayState on its own, so a query in which one of the
// parameters the signature is about occurs twice, or which carries both a
// request and a response, is refused rather than resolved by position.
func VerifyRedirectSignature(rawQuery string, cert *x509.Certificate) (bool, error) {
	vals := map[string]string{}
	repeated := ""
	for part := range strings.SplitSeq(rawQuery, "&") {
		k, v, _ := strings.Cut(part, "=")
		// Handlers read the query through net/url, which percent-decodes
		// names (and drops pairs it cannot decode). Match names the same
		// way, so both sides agree on which value belongs to which name.
		// Values stay raw: the signature covers the sender's encoding.
		k, err := url.QueryUnescape(k)
		if err != nil {
			continue
		}
		switch k {
		case "SAMLRequest", "SAMLResponse", "RelayState", "SigAlg", "Signature":
		default:
			continue
		}
		if _, dup := vals[k]; dup {
			if repeated == "" {
				repeated = k
			}
			continue
		}
		vals[k] = v
	}
	sigRaw, ok := vals["Signature"]
	if !ok {
		return false, nil
	}
	if repeated != "" {
		return true, fmt.Errorf("saml: ambiguous signed query: %s appears more than once", repeated)
	}
	_, hasReq := vals["SAMLRequest"]
	_, hasResp := vals["SAMLResponse"]
	if hasReq && hasResp {
		return true, errors.New("saml: ambiguous signed query: both SAMLRequest and SAMLResponse are present")
	}
	if cert == nil {
		return true, errors.New("saml: request is signed but no certificate is configured for this SP")
	}
	param := "SAMLRequest"
	if _, ok := vals[param]; !ok {
		param = "SAMLResponse"
	}
	signed := param + "=" + vals[param]
	if rs, ok := vals["RelayState"]; ok {
		signed += "&RelayState=" + rs
	}
	signed += "&SigAlg=" + vals["SigAlg"]
	sigB64, err := url.QueryUnescape(sigRaw)
	if err != nil {
		return true, errors.New("saml: bad Signature encoding")
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return true, errors.New("saml: bad Signature encoding")
	}
	alg, _ := url.QueryUnescape(vals["SigAlg"])
	if err := verifySignedInfo(alg, cert.PublicKey, []byte(signed), sig); err != nil {
		return true, fmt.Errorf("saml: invalid request signature: %w", err)
	}
	return true, nil
}

// ParseCertificate accepts PEM or bare base64 DER.
func ParseCertificate(s string) (*x509.Certificate, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if blk, _ := pem.Decode([]byte(s)); blk != nil {
		return x509.ParseCertificate(blk.Bytes)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, errors.New("saml: certificate is neither PEM nor base64 DER")
	}
	return x509.ParseCertificate(der)
}

// ---- Response building ----

// Attribute is a SAML attribute with one or more values.
type Attribute struct {
	Name   string
	Values []string
}

// Fault names supported in responses.
const (
	FaultNone          = ""
	FaultExpired       = "expired"
	FaultWrongAudience = "wrong_audience"
	FaultWrongIssuer   = "wrong_issuer"
	FaultBadSignature  = "bad_signature"
	FaultUnsigned      = "unsigned"
)

// ResponseParams describes a successful SSO response.
type ResponseParams struct {
	Issuer        string
	Destination   string // ACS URL
	Audience      string // SP entity ID
	InResponseTo  string // empty for IdP-initiated
	NameID        string
	NameIDFormat  string
	SessionIndex  string
	AuthnInstant  time.Time
	AuthnContext  string
	Attributes    []Attribute
	Lifetime      time.Duration
	SignAssertion bool
	SignResponse  bool
	// Encrypt, when set, wraps the signed assertion in EncryptedAssertion.
	Encrypt *Encryption
	// EncryptNameID, when set, sends the NameID as EncryptedID, and
	// EncryptAttributes each attribute as EncryptedAttribute. Both are
	// applied before the assertion is signed, so its signature covers the
	// encrypted forms, and combine with Encrypt.
	EncryptNameID     *Encryption
	EncryptAttributes *Encryption
	Fault             string
	Now               time.Time
}

// BuildResponse creates a signed samlp:Response and returns its XML.
func BuildResponse(p ResponseParams, key *rsa.PrivateKey, certDER []byte) (string, error) {
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	if p.Lifetime == 0 {
		p.Lifetime = 5 * time.Minute
	}
	issuer, audience := p.Issuer, p.Audience
	notBefore, notOnOrAfter := now.Add(-30*time.Second), now.Add(p.Lifetime)
	switch p.Fault {
	case FaultExpired:
		notBefore, notOnOrAfter = now.Add(-2*time.Hour), now.Add(-time.Hour)
	case FaultWrongAudience:
		audience = "urn:idpify:wrong-audience"
	case FaultWrongIssuer:
		issuer = p.Issuer + "/wrong-issuer"
	}

	scd := El("saml:SubjectConfirmationData", "NotOnOrAfter", Instant(notOnOrAfter), "Recipient", p.Destination)
	if p.InResponseTo != "" {
		scd.Attrs = append(scd.Attrs, Attr{"InResponseTo", p.InResponseTo})
	}
	nameID := El("saml:NameID", "Format", p.NameIDFormat).T(p.NameID)
	subjectID := nameID
	if p.EncryptNameID != nil {
		enc, err := encryptElement(nameID, "saml:EncryptedID", *p.EncryptNameID)
		if err != nil {
			return "", err
		}
		subjectID = enc
	}
	authnStmt := El("saml:AuthnStatement", "AuthnInstant", Instant(p.AuthnInstant), "SessionIndex", p.SessionIndex,
		"SessionNotOnOrAfter", Instant(now.Add(8*time.Hour))).Add(
		El("saml:AuthnContext").Add(El("saml:AuthnContextClassRef").T(p.AuthnContext)),
	)
	// tamper breaks the signed content for the bad_signature fault. It edits
	// the NameID, or, when that is encrypted, the clear-text SessionIndex, so
	// every encrypted element still decrypts.
	tamper := func(suffix string) {
		if p.EncryptNameID == nil {
			nameID.Text += suffix
			return
		}
		for i, a := range authnStmt.Attrs {
			if a.Name == "SessionIndex" {
				authnStmt.Attrs[i].Value += suffix
			}
		}
	}
	assertion := El("saml:Assertion", "ID", NewID(), "IssueInstant", Instant(now), "Version", "2.0").Add(
		El("saml:Issuer").T(issuer),
		El("saml:Subject").Add(
			subjectID,
			El("saml:SubjectConfirmation", "Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer").Add(scd),
		),
		El("saml:Conditions", "NotBefore", Instant(notBefore), "NotOnOrAfter", Instant(notOnOrAfter)).Add(
			El("saml:AudienceRestriction").Add(El("saml:Audience").T(audience)),
		),
		authnStmt,
	)
	if len(p.Attributes) > 0 {
		stmt := El("saml:AttributeStatement")
		for _, a := range p.Attributes {
			attr := El("saml:Attribute", "Name", a.Name, "NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
			for _, v := range a.Values {
				attr.Add(El("saml:AttributeValue").T(v))
			}
			if p.EncryptAttributes != nil {
				enc, err := encryptElement(attr, "saml:EncryptedAttribute", *p.EncryptAttributes)
				if err != nil {
					return "", err
				}
				attr = enc
			}
			stmt.Add(attr)
		}
		assertion.Add(stmt)
	}

	unsigned := p.Fault == FaultUnsigned
	if p.SignAssertion && !unsigned {
		if err := Sign(assertion, key, certDER); err != nil {
			return "", err
		}
	}
	if p.Fault == FaultBadSignature {
		// Modify signed content after signing so the digest no longer matches.
		tamper(".tampered")
	}
	var payload *Node = assertion
	if p.Encrypt != nil {
		enc, err := EncryptAssertion(assertion, *p.Encrypt)
		if err != nil {
			return "", err
		}
		payload = enc
	}
	resp := El("samlp:Response", "ID", NewID(), "Version", "2.0", "IssueInstant", Instant(now), "Destination", p.Destination)
	if p.InResponseTo != "" {
		resp.Attrs = append(resp.Attrs, Attr{"InResponseTo", p.InResponseTo})
	}
	resp.Add(
		El("saml:Issuer").T(issuer),
		El("samlp:Status").Add(El("samlp:StatusCode", "Value", StatusSuccess)),
		payload,
	)
	if (p.SignResponse || !p.SignAssertion) && !unsigned {
		if err := Sign(resp, key, certDER); err != nil {
			return "", err
		}
	}
	if p.Fault == FaultBadSignature && p.Encrypt == nil {
		// Break the Response signature too (when present) by editing again.
		tamper("!")
	}
	return resp.Canonical(), nil
}

// BuildErrorResponse creates an unsigned error response (e.g. NoPassive),
// issued at now.
func BuildErrorResponse(issuer, destination, inResponseTo, top, second, message string, now time.Time) string {
	code := El("samlp:StatusCode", "Value", top)
	if second != "" {
		code.Add(El("samlp:StatusCode", "Value", second))
	}
	status := El("samlp:Status").Add(code)
	if message != "" {
		status.Add(El("samlp:StatusMessage").T(message))
	}
	resp := El("samlp:Response", "ID", NewID(), "Version", "2.0", "IssueInstant", Instant(now), "Destination", destination)
	if inResponseTo != "" {
		resp.Attrs = append(resp.Attrs, Attr{"InResponseTo", inResponseTo})
	}
	resp.Add(El("saml:Issuer").T(issuer), status)
	return resp.Canonical()
}

// ---- Metadata ----

// IdPMetadata returns the IdP EntityDescriptor XML, with one signing
// KeyDescriptor per certificate, in the order given (current key first).
func IdPMetadata(entityID, ssoURL, sloURL string, certDERs ...[]byte) string {
	return IdPMetadataWithEncryption(entityID, ssoURL, sloURL, nil, certDERs...)
}

// IdPMetadataWithEncryption is IdPMetadata with, when encCertDER is set, a
// KeyDescriptor use="encryption" for that certificate after the signing
// ones, listing the algorithms the IdP decrypts (DecryptNameID).
func IdPMetadataWithEncryption(entityID, ssoURL, sloURL string, encCertDER []byte, certDERs ...[]byte) string {
	return IdPMetadataFull(entityID, ssoURL, sloURL, "", encCertDER, certDERs...)
}

// IdPMetadataFull is IdPMetadataWithEncryption with, when both sloURL and
// soapSLOURL are set, a third SingleLogoutService for the SOAP binding at
// soapSLOURL, after the HTTP-Redirect and HTTP-POST ones.
func IdPMetadataFull(entityID, ssoURL, sloURL, soapSLOURL string, encCertDER []byte, certDERs ...[]byte) string {
	idp := El("md:IDPSSODescriptor", "WantAuthnRequestsSigned", "false", "protocolSupportEnumeration", NSProtocol)
	keyInfo := func(der []byte) *Node {
		cert := base64.StdEncoding.EncodeToString(der)
		return El("ds:KeyInfo").Add(El("ds:X509Data").Add(El("ds:X509Certificate").T(cert)))
	}
	for _, der := range certDERs {
		idp.Add(El("md:KeyDescriptor", "use", "signing").Add(keyInfo(der)))
	}
	if encCertDER != nil {
		kd := El("md:KeyDescriptor", "use", "encryption").Add(keyInfo(encCertDER))
		for _, list := range [][][2]string{EncryptionMethods, KeyTransports} {
			for _, a := range list {
				kd.Add(El("md:EncryptionMethod", "Algorithm", a[0]))
			}
		}
		idp.Add(kd)
	}
	if sloURL != "" {
		idp.Add(
			El("md:SingleLogoutService", "Binding", BindingRedirect, "Location", sloURL),
			El("md:SingleLogoutService", "Binding", BindingPOST, "Location", sloURL),
		)
		if soapSLOURL != "" {
			idp.Add(El("md:SingleLogoutService", "Binding", BindingSOAP, "Location", soapSLOURL))
		}
	}
	idp.Add(
		El("md:NameIDFormat").T(NameIDEmail),
		El("md:NameIDFormat").T(NameIDPersistent),
		El("md:NameIDFormat").T(NameIDTransient),
		El("md:NameIDFormat").T(NameIDUnspecified),
		El("md:SingleSignOnService", "Binding", BindingRedirect, "Location", ssoURL),
		El("md:SingleSignOnService", "Binding", BindingPOST, "Location", ssoURL),
	)
	ed := El("md:EntityDescriptor", "entityID", entityID).Add(idp)
	return `<?xml version="1.0" encoding="UTF-8"?>` + "\n" + ed.Canonical()
}

// SPMetadata is what we extract from an SP's EntityDescriptor.
type SPMetadata struct {
	EntityID          string
	ACSURLs           []string
	NameIDFormat      string
	Certificate       string // signing certificate, PEM
	EncryptionCert    string // encryption certificate, PEM
	SignsRequest      bool
	WantsSignedAssert bool
	SLOURL            string
	SLOBinding        string // BindingRedirect or BindingPOST
	// SLOSOAPURL is the SOAP logout endpoint, set only when the metadata
	// has no HTTP-Redirect or HTTP-POST one.
	SLOSOAPURL string
}

type mdEntity struct {
	EntityID string `xml:"entityID,attr"`
	SP       *struct {
		AuthnRequestsSigned  bool `xml:"AuthnRequestsSigned,attr"`
		WantAssertionsSigned bool `xml:"WantAssertionsSigned,attr"`
		SLO                  []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata SingleLogoutService"`
		NameIDFormats []string `xml:"urn:oasis:names:tc:SAML:2.0:metadata NameIDFormat"`
		Keys          []struct {
			Use  string `xml:"use,attr"`
			Cert string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata KeyDescriptor"`
		ACS []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:metadata AssertionConsumerService"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:metadata SPSSODescriptor"`
}

// ParseSPMetadata parses an SP EntityDescriptor.
func ParseSPMetadata(data []byte) (*SPMetadata, error) {
	if bytes.Contains(data, []byte("<!DOCTYPE")) || bytes.Contains(data, []byte("<!ENTITY")) {
		return nil, errors.New("saml: DTDs are not allowed")
	}
	var ed mdEntity
	if err := xml.Unmarshal(data, &ed); err != nil {
		return nil, fmt.Errorf("saml: invalid metadata: %w", err)
	}
	if ed.EntityID == "" || ed.SP == nil {
		return nil, errors.New("saml: metadata has no entityID or SPSSODescriptor")
	}
	md := &SPMetadata{EntityID: ed.EntityID, SignsRequest: ed.SP.AuthnRequestsSigned}
	for _, a := range ed.SP.ACS {
		if a.Binding == BindingPOST && a.Location != "" {
			md.ACSURLs = append(md.ACSURLs, a.Location)
		}
	}
	if len(md.ACSURLs) == 0 {
		return nil, errors.New("saml: metadata has no HTTP-POST AssertionConsumerService")
	}
	if len(ed.SP.NameIDFormats) > 0 {
		md.NameIDFormat = strings.TrimSpace(ed.SP.NameIDFormats[0])
	}
	toPEM := func(c string) string {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c), ""))
		if err != nil {
			return ""
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	for _, k := range ed.SP.Keys {
		if strings.TrimSpace(k.Cert) == "" {
			continue
		}
		if (k.Use == "" || k.Use == "signing") && md.Certificate == "" {
			md.Certificate = toPEM(k.Cert)
		}
		if (k.Use == "" || k.Use == "encryption") && md.EncryptionCert == "" {
			md.EncryptionCert = toPEM(k.Cert)
		}
	}
	// Prefer HTTP-Redirect for logout, fall back to HTTP-POST.
	for _, want := range []string{BindingRedirect, BindingPOST} {
		for _, l := range ed.SP.SLO {
			if l.Binding == want && l.Location != "" && md.SLOURL == "" {
				md.SLOURL, md.SLOBinding = l.Location, l.Binding
			}
		}
	}
	if md.SLOURL == "" {
		for _, l := range ed.SP.SLO {
			if l.Binding == BindingSOAP && l.Location != "" && md.SLOSOAPURL == "" {
				md.SLOSOAPURL = l.Location
			}
		}
	}
	md.WantsSignedAssert = ed.SP.WantAssertionsSigned
	return md, nil
}
