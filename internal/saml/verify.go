package saml

// XML-DSig verification for messages SPs send us (AuthnRequest,
// LogoutRequest, LogoutResponse on the HTTP-POST binding).
//
// This needs a general canonicalizer, unlike signing (where we control the
// XML). The document is parsed into a small namespace-aware tree with
// encoding/xml's RawToken (which keeps prefixes), and Canonical XML 1.0 or
// Exclusive XML Canonicalization 1.0 is applied to it.
//
// Defenses against signature-wrapping:
//   - only an enveloped signature that is a direct child of the document
//     root is accepted, and its single Reference must point at the root's ID;
//   - the ID value must be unique in the document;
//   - the key comes from the SP's configured certificate, never from KeyInfo.
// The application then reads the same root element that was verified.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"sort"
	"strings"
)

// Canonicalization algorithms.
const (
	C14N10             = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	C14N10WithComments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
	ExcC14N            = "http://www.w3.org/2001/10/xml-exc-c14n#"
	ExcC14NWithComment = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
)

// Signature and digest algorithms accepted when verifying.
const (
	AlgRSASHA512    = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	AlgECDSASHA256  = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	AlgECDSASHA384  = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	AlgECDSASHA512  = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	AlgDigestSHA1   = "http://www.w3.org/2000/09/xmldsig#sha1"
	AlgDigestSHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	AlgDigestSHA512 = "http://www.w3.org/2001/04/xmlenc#sha512"
)

const xmlNamespace = "http://www.w3.org/XML/1998/namespace"

var ErrNotSigned = errors.New("saml: message has no XML signature")

// ---- tree ----

const (
	nElem = iota
	nText
	nComment
	nPI
)

type xattr struct{ prefix, local, value string }

type xnode struct {
	kind     int
	prefix   string
	local    string // element local name, or PI target
	attrs    []xattr
	ns       map[string]string // namespace declarations on this element ("" = default)
	children []*xnode
	parent   *xnode
	text     string // text, comment or PI data
}

func (n *xnode) attr(local string) (string, bool) {
	for _, a := range n.attrs {
		if a.prefix == "" && a.local == local {
			return a.value, true
		}
	}
	return "", false
}

// lookupNS resolves a prefix in n's scope.
func (n *xnode) lookupNS(prefix string) (string, bool) {
	for e := n; e != nil; e = e.parent {
		if u, ok := e.ns[prefix]; ok {
			return u, true
		}
	}
	switch prefix {
	case "xml":
		return xmlNamespace, true
	case "":
		return "", true // no default namespace
	}
	return "", false
}

func (n *xnode) uri() string { u, _ := n.lookupNS(n.prefix); return u }

// children returns direct element children with the given namespace and name.
func (n *xnode) elems(ns, local string) []*xnode {
	var out []*xnode
	for _, c := range n.children {
		if c.kind == nElem && c.local == local && c.uri() == ns {
			out = append(out, c)
		}
	}
	return out
}

func (n *xnode) one(ns, local string) (*xnode, error) {
	e := n.elems(ns, local)
	if len(e) != 1 {
		return nil, fmt.Errorf("saml: expected exactly one %s in %s, found %d", local, n.local, len(e))
	}
	return e[0], nil
}

func (n *xnode) textContent() string {
	var b strings.Builder
	for _, c := range n.children {
		if c.kind == nText {
			b.WriteString(c.text)
		}
	}
	return b.String()
}

// normalizedAttrs returns the attributes of the start tag t with XML
// attribute-value normalization applied: a literal tab, line feed or carriage
// return inside a value is a space (CR LF is one space), while the same
// characters written as character references keep their value. Canonical XML
// works on the normalized values, so a sender signs "a b" for a value that
// spans two lines.
//
// encoding/xml does not normalize, and its decoded values no longer tell a
// literal line feed from "&#10;". So the literals are replaced in the tag's
// raw bytes, data[start:end], and that tag is decoded again by encoding/xml.
// Inside one start tag the decoder has already accepted, a quote can only
// open or close an attribute value, which makes "inside a value" exact.
// Anything unexpected is an error rather than a guess.
func normalizedAttrs(data []byte, start, end int64, t xml.StartElement) ([]xml.Attr, error) {
	if start < 0 || end > int64(len(data)) || start >= end {
		return nil, errors.New("saml: malformed XML: start tag not found in the input")
	}
	raw := data[start:end]
	if !bytes.ContainsAny(raw, "\t\n\r") {
		return t.Attr, nil
	}
	if raw[0] != '<' || raw[len(raw)-1] != '>' {
		return nil, errors.New("saml: malformed XML: start tag not found in the input")
	}
	tag := make([]byte, 0, len(raw))
	var quote byte
	for i, c := range raw {
		switch {
		case quote == 0:
			if c == '"' || c == '\'' {
				quote = c
			}
		case c == quote:
			quote = 0
		case c == '\r' && i+1 < len(raw) && raw[i+1] == '\n':
			continue // CR LF is one line end: the LF becomes the space
		case c == '\t' || c == '\n' || c == '\r':
			c = ' '
		}
		tag = append(tag, c)
	}
	d := xml.NewDecoder(bytes.NewReader(tag))
	tok, err := d.RawToken()
	again, ok := tok.(xml.StartElement)
	if err != nil || !ok || d.InputOffset() != int64(len(tag)) || again.Name != t.Name || len(again.Attr) != len(t.Attr) {
		return nil, errors.New("saml: malformed XML: start tag cannot be normalized")
	}
	for i := range again.Attr {
		if again.Attr[i].Name != t.Attr[i].Name {
			return nil, errors.New("saml: malformed XML: start tag cannot be normalized")
		}
	}
	return again.Attr, nil
}

// maxDepth is how deeply elements may nest in a parsed message. SAML and
// SOAP messages need about 20 levels; the limit keeps every walk over a
// node's ancestors (namespace lookups, canonicalization) bounded, so the
// work stays linear in the message size.
const maxDepth = 128

func parseTree(data []byte) (*xnode, error) {
	if err := safeXML(data); err != nil {
		return nil, err
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	var root, cur *xnode
	depth := 0
	// Adjacent text and CDATA runs merge into one text node. The merged
	// text is collected in textBuf and stored once the run ends, so a run
	// of many sections costs time linear in its length.
	var textNode *xnode
	var textBuf []byte
	flush := func() {
		if textNode != nil {
			textNode.text = string(textBuf)
			textNode, textBuf = nil, textBuf[:0]
		}
	}
	for {
		start := d.InputOffset()
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("saml: malformed XML: %w", err)
		}
		if _, ok := tok.(xml.CharData); !ok {
			flush()
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth++; depth > maxDepth {
				return nil, fmt.Errorf("saml: XML nested too deeply (more than %d levels)", maxDepth)
			}
			attrs, err := normalizedAttrs(data, start, d.InputOffset(), t)
			if err != nil {
				return nil, err
			}
			n := &xnode{kind: nElem, prefix: t.Name.Space, local: t.Name.Local, ns: map[string]string{}, parent: cur}
			seen := make(map[xml.Name]bool, len(attrs))
			for _, a := range attrs {
				switch {
				case a.Name.Space == "xmlns":
					n.ns[a.Name.Local] = a.Value
				case a.Name.Space == "" && a.Name.Local == "xmlns":
					n.ns[""] = a.Value
				default:
					if seen[a.Name] {
						return nil, errors.New("saml: duplicate attribute")
					}
					seen[a.Name] = true
					n.attrs = append(n.attrs, xattr{a.Name.Space, a.Name.Local, a.Value})
				}
			}
			if cur == nil {
				if root != nil {
					return nil, errors.New("saml: multiple root elements")
				}
				root = n
			} else {
				cur.children = append(cur.children, n)
			}
			cur = n
		case xml.EndElement:
			if cur == nil || t.Name.Space != cur.prefix || t.Name.Local != cur.local {
				return nil, errors.New("saml: mismatched end tag")
			}
			cur = cur.parent
			depth--
		case xml.CharData:
			if cur == nil {
				if strings.TrimSpace(string(t)) != "" {
					return nil, errors.New("saml: text outside the root element")
				}
				continue
			}
			if textNode == nil {
				textNode = &xnode{kind: nText, parent: cur}
				cur.children = append(cur.children, textNode)
			}
			textBuf = append(textBuf, t...)
		case xml.Comment:
			if cur != nil {
				cur.children = append(cur.children, &xnode{kind: nComment, text: string(t), parent: cur})
			}
		case xml.ProcInst:
			if cur != nil {
				cur.children = append(cur.children, &xnode{kind: nPI, local: t.Target, text: string(t.Inst), parent: cur})
			}
		case xml.Directive:
			return nil, errors.New("saml: DTDs are not allowed")
		}
	}
	flush()
	if root == nil || cur != nil {
		return nil, errors.New("saml: incomplete XML document")
	}
	var check func(*xnode) error
	check = func(n *xnode) error {
		if n.kind != nElem {
			return nil
		}
		if _, ok := n.lookupNS(n.prefix); !ok {
			return fmt.Errorf("saml: unbound namespace prefix %q", n.prefix)
		}
		for _, a := range n.attrs {
			if a.prefix != "" {
				if _, ok := n.lookupNS(a.prefix); !ok {
					return fmt.Errorf("saml: unbound namespace prefix %q", a.prefix)
				}
			}
		}
		for _, c := range n.children {
			if err := check(c); err != nil {
				return err
			}
		}
		return nil
	}
	return root, check(root)
}

// ---- canonicalization ----

type c14nMode struct {
	exclusive bool
	comments  bool
	inclusive map[string]bool // exc-c14n InclusiveNamespaces PrefixList ("" = #default)
}

func modeFor(alg string, prefixList string) (c14nMode, error) {
	m := c14nMode{}
	switch alg {
	case ExcC14N:
		m.exclusive = true
	case ExcC14NWithComment:
		m.exclusive, m.comments = true, true
	case C14N10:
	case C14N10WithComments:
		m.comments = true
	default:
		return m, fmt.Errorf("saml: unsupported canonicalization %q", alg)
	}
	if m.exclusive && prefixList != "" {
		m.inclusive = map[string]bool{}
		for p := range strings.FieldsSeq(prefixList) {
			if p == "#default" {
				p = ""
			}
			m.inclusive[p] = true
		}
	}
	return m, nil
}

// canonicalize renders apex (minus the exclude subtree) as canonical XML.
// It runs before the signature is checked, so its work stays linear in the
// message: an element looks only at its own namespace declarations (the
// apex at those in scope), and the declarations rendered so far are a chain
// of one small set per rendering element on the path, never copied.
func canonicalize(apex, exclude *xnode, m c14nMode) []byte {
	var b bytes.Buffer
	c14nNode(&b, apex, exclude, m, nil, true)
	return b.Bytes()
}

type nsDecl struct{ prefix, uri string }

// renderedNS holds the namespace declarations an element rendered, linked
// to those of the nearest rendering ancestor. The chain is at most as long
// as the document is deep (maxDepth).
type renderedNS struct {
	parent *renderedNS
	decls  map[string]string
}

func (r *renderedNS) lookup(prefix string) (string, bool) {
	for ; r != nil; r = r.parent {
		if u, ok := r.decls[prefix]; ok {
			return u, true
		}
	}
	return "", false
}

func c14nNode(b *bytes.Buffer, n, exclude *xnode, m c14nMode, rendered *renderedNS, apex bool) {
	switch n.kind {
	case nText:
		b.WriteString(escapeText(n.text))
		return
	case nComment:
		if m.comments {
			b.WriteString("<!--" + n.text + "-->")
		}
		return
	case nPI:
		b.WriteString("<?" + n.local)
		if n.text != "" {
			b.WriteString(" " + n.text)
		}
		b.WriteString("?>")
		return
	}
	if n == exclude {
		return
	}

	// Prefixes whose binding may differ from what is rendered: at the apex
	// every prefix in scope, below it only those this element declares.
	// A prefix bound further up was rendered (or, by the same rules, left
	// out) where that binding came into scope, and is unchanged here.
	var scope []string
	if apex {
		seen := map[string]bool{}
		for e := n; e != nil; e = e.parent {
			for p := range e.ns {
				if !seen[p] {
					seen[p] = true
					scope = append(scope, p)
				}
			}
		}
	} else {
		for p := range n.ns {
			scope = append(scope, p)
		}
	}

	// Candidate namespace prefixes for this element.
	cands := map[string]bool{}
	if m.exclusive {
		cands[n.prefix] = true // visibly utilized (incl. default when unprefixed)
		for _, a := range n.attrs {
			if a.prefix != "" && a.prefix != "xml" {
				cands[a.prefix] = true
			}
		}
		for _, p := range scope {
			if m.inclusive[p] { // InclusiveNamespaces PrefixList, declared in scope
				cands[p] = true
			}
		}
	} else {
		for _, p := range scope {
			cands[p] = true
		}
		cands[n.prefix] = true
	}
	next := rendered
	var decls []nsDecl
	for p := range cands {
		if p == "xml" {
			continue
		}
		u, _ := n.lookupNS(p)
		prev, had := rendered.lookup(p)
		if p == "" && u == "" {
			// Emit xmlns="" only to undo a default rendered by an ancestor.
			if had && prev != "" {
				decls = append(decls, nsDecl{"", ""})
			} else {
				continue
			}
		} else if had && prev == u {
			continue
		} else {
			decls = append(decls, nsDecl{p, u})
		}
	}
	if len(decls) > 0 {
		next = &renderedNS{parent: rendered, decls: make(map[string]string, len(decls))}
		for _, d := range decls {
			next.decls[d.prefix] = d.uri
		}
	}
	sort.Slice(decls, func(i, j int) bool { return decls[i].prefix < decls[j].prefix })

	type sattr struct{ uri, qname, local, value string }
	attrs := make([]sattr, 0, len(n.attrs))
	for _, a := range n.attrs {
		u := ""
		q := a.local
		if a.prefix != "" {
			u, _ = n.lookupNS(a.prefix)
			q = a.prefix + ":" + a.local
		}
		attrs = append(attrs, sattr{u, q, a.local, a.value})
	}
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].uri != attrs[j].uri {
			return attrs[i].uri < attrs[j].uri
		}
		return attrs[i].local < attrs[j].local
	})

	qname := n.local
	if n.prefix != "" {
		qname = n.prefix + ":" + n.local
	}
	b.WriteString("<" + qname)
	for _, d := range decls {
		if d.prefix == "" {
			b.WriteString(` xmlns="` + escapeAttr(d.uri) + `"`)
		} else {
			b.WriteString(` xmlns:` + d.prefix + `="` + escapeAttr(d.uri) + `"`)
		}
	}
	for _, a := range attrs {
		b.WriteString(" " + a.qname + `="` + escapeAttr(a.value) + `"`)
	}
	b.WriteString(">")
	for _, c := range n.children {
		c14nNode(b, c, exclude, m, next, false)
	}
	b.WriteString("</" + qname + ">")
}

// ---- verification ----

// VerifyXMLSignature checks the enveloped signature on a message's root
// element against cert. It returns ErrNotSigned when there is none.
func VerifyXMLSignature(data []byte, cert *x509.Certificate) error {
	root, err := parseTree(data)
	if err != nil {
		return err
	}
	return verifyEnveloped(root, root, cert)
}

// verifyEnveloped checks the enveloped signature on apex, an element of the
// document root (the root itself, or the Body's element of a SOAP
// envelope). The signature must be a direct child of apex and reference
// apex's ID, which must be unique in the whole document.
func verifyEnveloped(root, apex *xnode, cert *x509.Certificate) error {
	sigs := apex.elems(NSDSig, "Signature")
	if len(sigs) == 0 {
		return ErrNotSigned
	}
	if len(sigs) > 1 {
		return errors.New("saml: more than one Signature on the message")
	}
	if cert == nil {
		return errors.New("saml: message is signed but no certificate is configured for this SP")
	}
	sig := sigs[0]
	id, ok := apex.attr("ID")
	if !ok || id == "" {
		return errors.New("saml: signed element has no ID")
	}
	if n := countID(root, id); n != 1 {
		return fmt.Errorf("saml: ID %q appears %d times (possible signature wrapping)", id, n)
	}

	si, err := sig.one(NSDSig, "SignedInfo")
	if err != nil {
		return err
	}
	svNode, err := sig.one(NSDSig, "SignatureValue")
	if err != nil {
		return err
	}
	cmNode, err := si.one(NSDSig, "CanonicalizationMethod")
	if err != nil {
		return err
	}
	smNode, err := si.one(NSDSig, "SignatureMethod")
	if err != nil {
		return err
	}
	ref, err := si.one(NSDSig, "Reference")
	if err != nil {
		return err
	}
	if uri, _ := ref.attr("URI"); uri != "#"+id {
		return fmt.Errorf("saml: signature references %q, not the message root (#%s)", uri, id)
	}

	// Reference transforms: enveloped signature + one canonicalization.
	refMode, err := modeFor(C14N10, "") // default when no c14n transform is listed
	if err != nil {
		return err
	}
	enveloped := false
	if ts := ref.elems(NSDSig, "Transforms"); len(ts) == 1 {
		for _, t := range ts[0].elems(NSDSig, "Transform") {
			alg, _ := t.attr("Algorithm")
			if alg == AlgEnveloped {
				enveloped = true
				continue
			}
			m, err := modeFor(alg, inclusivePrefixes(t))
			if err != nil {
				return fmt.Errorf("saml: unsupported transform %q", alg)
			}
			refMode = m
		}
	} else if len(ts) > 1 {
		return errors.New("saml: multiple Transforms elements")
	}
	if !enveloped {
		return errors.New("saml: signature must use the enveloped-signature transform")
	}
	refMode.comments = false // a "#id" reference never includes comments

	dmNode, err := ref.one(NSDSig, "DigestMethod")
	if err != nil {
		return err
	}
	dvNode, err := ref.one(NSDSig, "DigestValue")
	if err != nil {
		return err
	}
	dmAlg, _ := dmNode.attr("Algorithm")
	h, err := digestHash(dmAlg)
	if err != nil {
		return err
	}
	h.Write(canonicalize(apex, sig, refMode))
	want, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(dvNode.textContent()), ""))
	if err != nil {
		return errors.New("saml: DigestValue is not base64")
	}
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return errors.New("saml: digest mismatch: the message was modified after signing")
	}

	cmAlg, _ := cmNode.attr("Algorithm")
	siMode, err := modeFor(cmAlg, inclusivePrefixes(cmNode))
	if err != nil {
		return err
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(svNode.textContent()), ""))
	if err != nil {
		return errors.New("saml: SignatureValue is not base64")
	}
	smAlg, _ := smNode.attr("Algorithm")
	return verifySignedInfo(smAlg, cert.PublicKey, canonicalize(si, nil, siMode), sigBytes)
}

func inclusivePrefixes(n *xnode) string {
	for _, c := range n.children {
		if c.kind == nElem && c.local == "InclusiveNamespaces" && (c.uri() == ExcC14N || c.uri() == ExcC14NWithComment) {
			v, _ := c.attr("PrefixList")
			return v
		}
	}
	return ""
}

func countID(n *xnode, id string) int {
	count := 0
	if n.kind == nElem {
		for _, a := range n.attrs {
			if (a.local == "ID" || a.local == "Id" || a.local == "id") && a.value == id {
				count++
			}
		}
		for _, c := range n.children {
			count += countID(c, id)
		}
	}
	return count
}

func digestHash(alg string) (hash.Hash, error) {
	switch alg {
	case AlgDigestSHA1:
		return sha1.New(), nil
	case AlgDigestSHA2:
		return sha256.New(), nil
	case AlgDigestSHA384:
		return sha512.New384(), nil
	case AlgDigestSHA512:
		return sha512.New(), nil
	}
	return nil, fmt.Errorf("saml: unsupported digest %q", alg)
}

func verifySignedInfo(alg string, pub any, signedInfo, sig []byte) error {
	var (
		h    crypto.Hash
		isEC bool
	)
	switch alg {
	case AlgRSASHA1:
		h = crypto.SHA1
	case AlgRSASHA256:
		h = crypto.SHA256
	case AlgRSASHA512:
		h = crypto.SHA512
	case AlgECDSASHA256:
		h, isEC = crypto.SHA256, true
	case AlgECDSASHA384:
		h, isEC = crypto.SHA384, true
	case AlgECDSASHA512:
		h, isEC = crypto.SHA512, true
	default:
		return fmt.Errorf("saml: unsupported signature algorithm %q", alg)
	}
	hh := h.New()
	hh.Write(signedInfo)
	digest := hh.Sum(nil)
	bad := errors.New("saml: invalid signature (wrong key, or SignedInfo was modified)")
	if isEC {
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("saml: ECDSA signature but the SP certificate has no EC key")
		}
		// XML-DSig ECDSA signatures are r || s, each the curve size.
		if len(sig) == 0 || len(sig)%2 != 0 {
			return bad
		}
		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(k, digest, r, s) {
			return bad
		}
		return nil
	}
	k, ok := pub.(*rsa.PublicKey)
	if !ok {
		return errors.New("saml: RSA signature but the SP certificate has no RSA key")
	}
	if err := rsa.VerifyPKCS1v15(k, h, digest, sig); err != nil {
		return bad
	}
	return nil
}
