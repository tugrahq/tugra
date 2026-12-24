// Package saml is the part of the SAML 2.0 service provider that handles XML
// that comes from outside: the metadata of an identity provider, the response
// that the browser posts to the assertion consumer service, and the request
// that Tugra sends. The signature check itself is the library
// github.com/russellhaering/gosaml2 with goxmldsig (see docs/decisions.md,
// "SAML service provider"); this package adds the rules around it so that the
// answer is only believed when every one of them holds:
//
//   - the document is scanned before the library sees it: size, depth, no
//     DTD or entity, one Assertion, unique IDs, signature algorithms without
//     SHA-1;
//   - the library verifies the signature against the certificates that the
//     administrator stored, and gives back only the signed content;
//   - then the content is checked: issuer, destination, InResponseTo,
//     recipient, audience, times, one subject.
//
// Nothing here reads the network or the database.
package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// The namespaces of the SAML documents that matter here.
const (
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"
)

// The limits of a document, in bytes, elements and nesting.
const (
	// MaxResponse is the largest base64 text of a response that is read, and
	// MaxMetadata the largest metadata document.
	MaxResponse = 512 << 10
	MaxMetadata = 256 << 10
	// maxElements and maxDepth bound the work that the parsers do.
	maxElements = 20000
	maxDepth    = 64
)

// Errors of a document that cannot be believed. They name a class, never the
// content of the document.
var (
	// ErrMalformed: not base64 or not XML, too large or too deep, a DTD, an
	// entity or a processing instruction, or another encoding than UTF-8.
	ErrMalformed = errors.New("saml: the document is malformed")
	// ErrStructure: an element is missing, twice or in a place where it does
	// not belong (a second assertion, a repeated ID).
	ErrStructure = errors.New("saml: the document has a structure that is not accepted")
	// ErrUnsupported: an encrypted assertion, or a signature algorithm that is not accepted.
	ErrUnsupported = errors.New("saml: the document uses something that is not supported")
)

// The signature and digest methods that are accepted. SHA-1 and MD5 are not.
var allowedAlgorithms = map[string]bool{
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha384":   true,
	"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384": true,
	"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": true,
	"http://www.w3.org/2001/04/xmlenc#sha256":             true,
	"http://www.w3.org/2001/04/xmldsig-more#sha384":       true,
	"http://www.w3.org/2001/04/xmlenc#sha512":             true,
}

// shape is what the scan learned about a document.
type shape struct {
	root string // local name of the root element
	// responses and assertions count the elements of that name in the SAML
	// namespaces, at any depth.
	responses, assertions, signatures int
}

// scan reads the whole document once with the standard XML tokenizer and
// refuses what the SAML flow never needs. It does not trust anything it finds:
// it only decides whether the document may be given to the signature check.
// signed says that the signature algorithms are checked.
func scan(doc []byte, limit int, signed bool) (shape, error) {
	var s shape
	if len(doc) == 0 || len(doc) > limit {
		return s, ErrMalformed
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true
	d.Entity = nil // nothing but the five predefined entities
	ids := map[string]bool{}
	depth, elements := 0, 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return s, ErrMalformed
		}
		switch t := tok.(type) {
		case xml.Directive:
			// <!DOCTYPE and <!ENTITY: no DTD of any kind.
			return s, ErrMalformed
		case xml.ProcInst:
			if t.Target != "xml" {
				return s, ErrMalformed
			}
		case xml.StartElement:
			depth++
			elements++
			if depth > maxDepth || elements > maxElements {
				return s, ErrMalformed
			}
			if s.root == "" {
				s.root = t.Name.Local
			}
			if err := s.element(t, ids, signed); err != nil {
				return s, err
			}
		case xml.EndElement:
			depth--
		}
	}
	if s.root == "" {
		return s, ErrMalformed
	}
	return s, nil
}

func (s *shape) element(t xml.StartElement, ids map[string]bool, signed bool) error {
	switch {
	case t.Name.Space == nsProtocol && t.Name.Local == "Response":
		s.responses++
	case t.Name.Space == nsAssertion && t.Name.Local == "Assertion":
		s.assertions++
	case t.Name.Space == nsAssertion && t.Name.Local == "EncryptedAssertion", t.Name.Space == nsAssertion && t.Name.Local == "EncryptedID":
		if signed {
			return ErrUnsupported
		}
	case t.Name.Space == nsDSig && t.Name.Local == "Signature":
		s.signatures++
	}
	for _, a := range t.Attr {
		// ID is the attribute that a signature reference can point to. The same
		// value twice is how a wrapping attack makes a reference ambiguous.
		if a.Name.Local == "ID" || a.Name.Local == "Id" {
			if ids[a.Value] {
				return ErrStructure
			}
			ids[a.Value] = true
		}
		if signed && t.Name.Space == nsDSig && a.Name.Local == "Algorithm" &&
			(t.Name.Local == "SignatureMethod" || t.Name.Local == "DigestMethod") && !allowedAlgorithms[a.Value] {
			return ErrUnsupported
		}
	}
	return nil
}

// clean trims the space that XML allows around a value. It is the only
// normalization applied to an identifier or an address from a response.
func clean(s string) string { return strings.TrimSpace(s) }
