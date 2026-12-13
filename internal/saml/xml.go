// Package saml builds and signs SAML 2.0 IdP messages without third-party
// libraries.
//
// XML-DSig normally requires a full Exclusive Canonicalization (exc-c14n)
// implementation. As an IdP we only need to sign XML we generate ourselves, so
// Node.Render emits markup that is already in exc-c14n form: sorted
// attributes, explicit end tags, canonical escaping and namespace declarations
// placed exactly where exc-c14n would render them. The bytes we digest are
// therefore the same bytes a verifier computes after canonicalizing the
// received document.
package saml

import (
	"maps"
	"sort"
	"strings"
)

// Namespace URIs by prefix. Every element uses one of these prefixes; no
// default namespace is used anywhere, which keeps canonicalization simple.
var namespaces = map[string]string{
	"samlp":  "urn:oasis:names:tc:SAML:2.0:protocol",
	"saml":   "urn:oasis:names:tc:SAML:2.0:assertion",
	"ds":     "http://www.w3.org/2000/09/xmldsig#",
	"md":     "urn:oasis:names:tc:SAML:2.0:metadata",
	"xenc":   "http://www.w3.org/2001/04/xmlenc#",
	"xenc11": "http://www.w3.org/2009/xmlenc11#",
	// SOAP 1.1 envelope, for Single Logout over the SOAP binding.
	"soap-env": "http://schemas.xmlsoap.org/soap/envelope/",
}

const (
	NSProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	NSAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	NSDSig      = "http://www.w3.org/2000/09/xmldsig#"
	NSMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
)

// Attr is an unprefixed attribute.
type Attr struct{ Name, Value string }

// Node is an element with a prefixed name, attributes and either text or
// child elements (never mixed content).
type Node struct {
	Name     string
	Attrs    []Attr
	Children []*Node
	Text     string
}

// El creates an element. attrs are name/value pairs.
func El(name string, attrs ...string) *Node {
	n := &Node{Name: name}
	for i := 0; i+1 < len(attrs); i += 2 {
		n.Attrs = append(n.Attrs, Attr{attrs[i], attrs[i+1]})
	}
	return n
}

// Add appends children and returns n.
func (n *Node) Add(children ...*Node) *Node {
	for _, c := range children {
		if c != nil {
			n.Children = append(n.Children, c)
		}
	}
	return n
}

// T sets text content and returns n.
func (n *Node) T(text string) *Node { n.Text = text; return n }

// Attr returns an attribute value.
func (n *Node) Attr(name string) string {
	for _, a := range n.Attrs {
		if a.Name == name {
			return a.Value
		}
	}
	return ""
}

// Find returns the first direct child with the given name.
func (n *Node) Find(name string) *Node {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Canonical renders n as a standalone exc-c14n subtree.
func (n *Node) Canonical() string {
	var b strings.Builder
	n.render(&b, nil)
	return b.String()
}

// String renders n as a document fragment (identical to Canonical).
func (n *Node) String() string { return n.Canonical() }

func prefixOf(name string) string {
	if before, _, ok := strings.Cut(name, ":"); ok {
		return before
	}
	return ""
}

func (n *Node) render(b *strings.Builder, scope map[string]string) {
	p := prefixOf(n.Name)
	uri := namespaces[p]
	childScope := scope
	b.WriteByte('<')
	b.WriteString(n.Name)
	// exc-c14n: render a namespace node only if visibly utilized by this
	// element and not already rendered by an output ancestor. Attributes are
	// unprefixed, so only the element's own prefix is utilized.
	if p != "" && scope[p] != uri {
		b.WriteString(` xmlns:`)
		b.WriteString(p)
		b.WriteString(`="`)
		b.WriteString(escapeAttr(uri))
		b.WriteByte('"')
		childScope = make(map[string]string, len(scope)+1)
		maps.Copy(childScope, scope)
		childScope[p] = uri
	}
	attrs := append([]Attr(nil), n.Attrs...)
	sort.Slice(attrs, func(i, j int) bool { return attrs[i].Name < attrs[j].Name })
	for _, a := range attrs {
		b.WriteByte(' ')
		b.WriteString(a.Name)
		b.WriteString(`="`)
		b.WriteString(escapeAttr(a.Value))
		b.WriteByte('"')
	}
	b.WriteByte('>')
	if len(n.Children) == 0 {
		b.WriteString(escapeText(n.Text))
	}
	for _, c := range n.Children {
		c.render(b, childScope)
	}
	b.WriteString("</")
	b.WriteString(n.Name)
	b.WriteByte('>')
}

// The replacers are built once: building one allocates kilobytes, which
// per attribute or text node would cost far more than the message's size.
// A Replacer is safe for concurrent use.
var (
	textEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")
	attrEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", `"`, "&quot;", "\t", "&#x9;", "\n", "&#xA;", "\r", "&#xD;")
)

func escapeText(s string) string { return textEscaper.Replace(s) }

func escapeAttr(s string) string { return attrEscaper.Replace(s) }
