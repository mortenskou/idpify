package saml

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const (
	AlgExcC14N    = "http://www.w3.org/2001/10/xml-exc-c14n#"
	AlgEnveloped  = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	AlgRSASHA256  = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgRSASHA1    = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	AlgDigestSHA2 = "http://www.w3.org/2001/04/xmlenc#sha256"
)

// Sign computes an enveloped XML signature over n (which must carry an ID
// attribute and contain an Issuer as its first child) and inserts the
// ds:Signature element directly after the Issuer, as the SAML schema requires.
func Sign(n *Node, key *rsa.PrivateKey, certDER []byte) error {
	id := n.Attr("ID")
	if id == "" {
		return errors.New("saml: element to sign has no ID")
	}
	// The signature is not yet part of n, so this equals the output of the
	// enveloped-signature transform followed by exc-c14n.
	digest := sha256.Sum256([]byte(n.Canonical()))

	signedInfo := El("ds:SignedInfo").Add(
		El("ds:CanonicalizationMethod", "Algorithm", AlgExcC14N),
		El("ds:SignatureMethod", "Algorithm", AlgRSASHA256),
		El("ds:Reference", "URI", "#"+id).Add(
			El("ds:Transforms").Add(
				El("ds:Transform", "Algorithm", AlgEnveloped),
				El("ds:Transform", "Algorithm", AlgExcC14N),
			),
			El("ds:DigestMethod", "Algorithm", AlgDigestSHA2),
			El("ds:DigestValue").T(base64.StdEncoding.EncodeToString(digest[:])),
		),
	)
	siDigest := sha256.Sum256([]byte(signedInfo.Canonical()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, siDigest[:])
	if err != nil {
		return err
	}
	signature := El("ds:Signature").Add(
		signedInfo,
		El("ds:SignatureValue").T(base64.StdEncoding.EncodeToString(sig)),
		El("ds:KeyInfo").Add(
			El("ds:X509Data").Add(
				El("ds:X509Certificate").T(base64.StdEncoding.EncodeToString(certDER)),
			),
		),
	)
	insertAfterIssuer(n, signature)
	return nil
}

func insertAfterIssuer(n *Node, child *Node) {
	idx := 0
	for i, c := range n.Children {
		if c.Name == "saml:Issuer" {
			idx = i + 1
			break
		}
	}
	n.Children = append(n.Children, nil)
	copy(n.Children[idx+1:], n.Children[idx:])
	n.Children[idx] = child
}
