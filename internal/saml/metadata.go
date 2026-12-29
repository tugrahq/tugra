package saml

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"time"
)

// The bindings of the single sign-on service.
const (
	// BindingRedirect is the binding that the authentication request uses.
	BindingRedirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
	// BindingPost is the binding of the response, and the one that Tugra
	// offers at its assertion consumer service.
	BindingPost = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
	protocol20  = "urn:oasis:names:tc:SAML:2.0:protocol"
)

// The limits of what is kept from metadata.
const (
	// MaxCertificates is how many signing certificates a provider has.
	MaxCertificates = 5
	// MaxEntityID is the longest entity id, in bytes.
	MaxEntityID = 512
	// MaxURL is the longest address that is kept.
	MaxURL = 1024
)

// The errors of metadata, besides the classes of a malformed document.
var (
	// ErrNotIdP: the document is no description of an identity provider that
	// Tugra can use: the root is not one EntityDescriptor, or it has no
	// IDPSSODescriptor for SAML 2.0, no single sign-on service with the
	// redirect binding, or no signing certificate.
	ErrNotIdP = errors.New("saml: the metadata does not describe an identity provider that can be used")
	// ErrMetadataExpired: validUntil is in the past.
	ErrMetadataExpired = errors.New("saml: the metadata is expired")
)

// IdPMetadata is what Tugra keeps of the metadata of an identity provider.
type IdPMetadata struct {
	// EntityID is the issuer that the provider puts in its responses.
	EntityID string
	// SSOURL is the single sign-on service with the HTTP-Redirect binding.
	SSOURL string
	// Certificates are the signing certificates (DER), in the order of the
	// document, without duplicates. A key with no use counts as a signing key.
	Certificates [][]byte
	// ValidUntil is the validUntil of the document; zero if it has none.
	ValidUntil time.Time
	// WantRequestsSigned is WantAuthnRequestsSigned of the provider.
	WantRequestsSigned bool
}

type entityXML struct {
	XMLName    xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID   string   `xml:"entityID,attr"`
	ValidUntil string   `xml:"validUntil,attr"`
	IDP        []struct {
		Protocols string `xml:"protocolSupportEnumeration,attr"`
		WantSign  string `xml:"WantAuthnRequestsSigned,attr"`
		Keys      []struct {
			Use   string   `xml:"use,attr"`
			Certs []string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
		SSO []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
		} `xml:"SingleSignOnService"`
	} `xml:"IDPSSODescriptor"`
}

// ParseIdPMetadata reads the metadata of one identity provider. now is the time
// that validUntil is compared with. The signature of the metadata, if it has
// one, is not checked: the administrator vouches for the address it came from
// or for the text pasted. A federation document with more than one entity is
// refused: the administrator pastes the entity they mean.
func ParseIdPMetadata(doc []byte, now time.Time) (IdPMetadata, error) {
	sh, err := scan(doc, MaxMetadata, false)
	if err != nil {
		return IdPMetadata{}, err
	}
	if sh.root != "EntityDescriptor" {
		return IdPMetadata{}, ErrNotIdP
	}
	var e entityXML
	if err := xml.Unmarshal(doc, &e); err != nil {
		return IdPMetadata{}, ErrNotIdP
	}
	out := IdPMetadata{EntityID: clean(e.EntityID)}
	if out.EntityID == "" || len(out.EntityID) > MaxEntityID || strings.ContainsFunc(out.EntityID, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return IdPMetadata{}, ErrNotIdP
	}
	if e.ValidUntil != "" {
		if out.ValidUntil, err = time.Parse(time.RFC3339, e.ValidUntil); err != nil {
			return IdPMetadata{}, ErrNotIdP
		}
		if !now.Before(out.ValidUntil) {
			return IdPMetadata{}, ErrMetadataExpired
		}
	}
	weak := false
	for _, d := range e.IDP {
		if !containsToken(d.Protocols, protocol20) {
			continue
		}
		out.WantRequestsSigned = d.WantSign == "true" || d.WantSign == "1"
		for _, s := range d.SSO {
			if s.Binding == BindingRedirect && out.SSOURL == "" {
				out.SSOURL = clean(s.Location)
			}
		}
		for _, k := range d.Keys {
			if k.Use != "" && k.Use != "signing" {
				continue
			}
			for _, c := range k.Certs {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c), ""))
				if err != nil {
					return IdPMetadata{}, ErrNotIdP
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return IdPMetadata{}, ErrNotIdP
				}
				if WeakKey(cert) {
					weak = true // not trusted: left out
					continue
				}
				if !hasCert(out.Certificates, der) {
					out.Certificates = append(out.Certificates, der)
				}
			}
		}
		break // the first descriptor for SAML 2.0
	}
	if len(out.Certificates) == 0 && weak {
		return IdPMetadata{}, ErrWeakKey
	}
	if len(out.Certificates) == 0 || len(out.Certificates) > MaxCertificates || CheckSSOURL(out.SSOURL) != nil {
		return IdPMetadata{}, ErrNotIdP
	}
	return out, nil
}

// CheckSSOURL checks the form of the address of a single sign-on service: an
// https address, or http for the local test host, with a host, no user info
// and no fragment. That the host may be reached is the rule of internal/egress
// at the time of the request, which is where the browser is sent: nothing of
// ours is sent to it.
func CheckSSOURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || len(raw) > MaxURL || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Fragment != "" ||
		strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r == 0x7f || r > 0x7e }) {
		return ErrNotIdP
	}
	return nil
}

func containsToken(list, want string) bool {
	for _, f := range strings.Fields(list) {
		if f == want {
			return true
		}
	}
	return false
}

func hasCert(list [][]byte, der []byte) bool {
	for _, c := range list {
		if string(c) == string(der) {
			return true
		}
	}
	return false
}

// ParseCertificates parses DER certificates, as stored.
func ParseCertificates(ders [][]byte) ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, 0, len(ders))
	for _, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
