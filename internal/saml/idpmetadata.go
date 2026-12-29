package saml

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"sort"
	"strings"
	"time"
)

// Name identifier formats that Tugra releases as an identity provider.
const (
	// FormatPersistent is a stable, opaque name: the id of the user.
	FormatPersistent = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
)

// IdPDescriptor is what the metadata of Tugra as an identity provider says.
type IdPDescriptor struct {
	// EntityID is the issuer of the assertions; SSOURL the single sign-on
	// service, which has the HTTP-Redirect binding only.
	EntityID, SSOURL string
	// Certificates (DER) are the signing certificates that are published: the
	// one that signs now first, then the next one, then the retired ones. Only
	// the first signs.
	Certificates [][]byte
	// WantRequestsSigned is WantAuthnRequestsSigned.
	WantRequestsSigned bool
	// ValidUntil, if not zero, is the validUntil of the document.
	ValidUntil time.Time
}

// BuildIdPMetadata returns the metadata of Tugra as an identity provider for one
// application. Every value is escaped, never concatenated into markup.
func BuildIdPMetadata(d IdPDescriptor) ([]byte, error) {
	if d.EntityID == "" || d.SSOURL == "" || len(d.Certificates) == 0 {
		return nil, errors.New("saml: the metadata needs an entity id, an address and a certificate")
	}
	var b bytes.Buffer
	attr := func(name, value string) {
		b.WriteString(" " + name + `="`)
		_ = xml.EscapeText(&b, []byte(value))
		b.WriteString(`"`)
	}
	b.WriteString(xml.Header)
	b.WriteString(`<md:EntityDescriptor xmlns:md="` + nsMetadata + `" xmlns:ds="` + nsDSig + `"`)
	attr("entityID", d.EntityID)
	if !d.ValidUntil.IsZero() {
		attr("validUntil", d.ValidUntil.UTC().Format("2006-01-02T15:04:05Z"))
	}
	b.WriteString(`><md:IDPSSODescriptor protocolSupportEnumeration="` + nsProtocol + `"`)
	if d.WantRequestsSigned {
		attr("WantAuthnRequestsSigned", "true")
	} else {
		attr("WantAuthnRequestsSigned", "false")
	}
	b.WriteString(`>`)
	for _, der := range d.Certificates {
		b.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`)
		b.WriteString(base64.StdEncoding.EncodeToString(der))
		b.WriteString(`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
	}
	b.WriteString(`<md:NameIDFormat>` + FormatPersistent + `</md:NameIDFormat>`)
	b.WriteString(`<md:NameIDFormat>` + FormatEmail + `</md:NameIDFormat>`)
	b.WriteString(`<md:SingleSignOnService`)
	attr("Binding", BindingRedirect)
	attr("Location", d.SSOURL)
	b.WriteString(`/></md:IDPSSODescriptor></md:EntityDescriptor>`)
	return b.Bytes(), nil
}

// SPDescriptor is what Tugra keeps of the metadata of an application (a service
// provider) that signs in with it.
type SPDescriptor struct {
	// EntityID is the issuer of the requests of the application.
	EntityID string
	// ACSURLs are the assertion consumer services with the POST binding, sorted,
	// without duplicates; DefaultACS is the one marked default, else the one
	// with the lowest index.
	ACSURLs    []string
	DefaultACS string
	// Certificates are the signing certificates (DER), for signed requests.
	Certificates [][]byte
	// ValidUntil is the validUntil of the document; zero if it has none.
	ValidUntil time.Time
}

// ErrNotSP: the document is no description of a service provider that Tugra can
// use: not one EntityDescriptor, no SPSSODescriptor for SAML 2.0, or no
// assertion consumer service with the POST binding.
var ErrNotSP = errors.New("saml: the metadata does not describe a service provider that can be used")

type spEntityXML struct {
	XMLName    xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:metadata EntityDescriptor"`
	EntityID   string   `xml:"entityID,attr"`
	ValidUntil string   `xml:"validUntil,attr"`
	SP         []struct {
		Protocols string `xml:"protocolSupportEnumeration,attr"`
		Keys      []struct {
			Use   string   `xml:"use,attr"`
			Certs []string `xml:"http://www.w3.org/2000/09/xmldsig# KeyInfo>X509Data>X509Certificate"`
		} `xml:"KeyDescriptor"`
		ACS []struct {
			Binding   string `xml:"Binding,attr"`
			Location  string `xml:"Location,attr"`
			Index     string `xml:"index,attr"`
			IsDefault string `xml:"isDefault,attr"`
		} `xml:"AssertionConsumerService"`
	} `xml:"SPSSODescriptor"`
}

// ParseSPMetadata reads the metadata of one service provider. Like
// ParseIdPMetadata it does not check a signature on the document: the
// administrator vouches for the address or the text. Addresses are returned as
// they are; the caller applies the rules of a registered address.
func ParseSPMetadata(doc []byte, now time.Time) (SPDescriptor, error) {
	sh, err := scan(doc, MaxMetadata, false)
	if err != nil {
		return SPDescriptor{}, err
	}
	if sh.root != "EntityDescriptor" {
		return SPDescriptor{}, ErrNotSP
	}
	var e spEntityXML
	if err := xml.Unmarshal(doc, &e); err != nil {
		return SPDescriptor{}, ErrNotSP
	}
	out := SPDescriptor{EntityID: clean(e.EntityID)}
	if out.EntityID == "" || len(out.EntityID) > MaxEntityID || strings.ContainsFunc(out.EntityID, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return SPDescriptor{}, ErrNotSP
	}
	if e.ValidUntil != "" {
		if out.ValidUntil, err = time.Parse(time.RFC3339, e.ValidUntil); err != nil {
			return SPDescriptor{}, ErrNotSP
		}
		if !now.Before(out.ValidUntil) {
			return SPDescriptor{}, ErrMetadataExpired
		}
	}
	for _, d := range e.SP {
		if !containsToken(d.Protocols, protocol20) {
			continue
		}
		type indexed struct {
			url      string
			index    int
			explicit bool
		}
		var acs []indexed
		for i, a := range d.ACS {
			if a.Binding != BindingPost {
				continue // other bindings are ignored
			}
			item := indexed{url: clean(a.Location), index: i}
			if item.url == "" {
				return SPDescriptor{}, ErrNotSP // an address that is nothing
			}
			item.explicit = a.IsDefault == "true" || a.IsDefault == "1"
			acs = append(acs, item)
		}
		if len(acs) == 0 || len(acs) > 50 {
			return SPDescriptor{}, ErrNotSP
		}
		sort.SliceStable(acs, func(i, j int) bool {
			if acs[i].explicit != acs[j].explicit {
				return acs[i].explicit
			}
			return acs[i].index < acs[j].index
		})
		out.DefaultACS = acs[0].url
		for _, a := range acs {
			out.ACSURLs = append(out.ACSURLs, a.url)
		}
		sort.Strings(out.ACSURLs)
		out.ACSURLs = compact(out.ACSURLs)
		weak := false
		for _, k := range d.Keys {
			if k.Use != "" && k.Use != "signing" {
				continue
			}
			for _, c := range k.Certs {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c), ""))
				if err != nil {
					return SPDescriptor{}, ErrNotSP
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return SPDescriptor{}, ErrNotSP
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
		if len(out.Certificates) == 0 && weak {
			return SPDescriptor{}, ErrWeakKey
		}
		if len(out.Certificates) > MaxCertificates {
			return SPDescriptor{}, ErrNotSP
		}
		return out, nil // the first descriptor for SAML 2.0
	}
	return SPDescriptor{}, ErrNotSP
}

func compact(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
