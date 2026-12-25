package saml

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/url"
	"time"
)

// NewRequestID returns the id of an authentication request: 128 random bits.
// An XML id may not start with a digit, so it starts with an underscore.
func NewRequestID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return "_" + hex.EncodeToString(b)
}

// Request is what the authentication request of a sign-in says.
type Request struct {
	// ID is NewRequestID, kept by the caller to check InResponseTo.
	ID string
	// SPEntityID is the issuer of the request and so the audience of the answer.
	SPEntityID string
	// ACSURL is where the provider has to send the response. SSOURL is the
	// address of the provider that the request goes to.
	ACSURL, SSOURL string
	// Now is the time of the request; zero is the time now.
	Now time.Time
	// ForceAuthn asks the provider to make the person sign in again.
	ForceAuthn bool
}

// AuthnRequest returns the XML of the request. Values are escaped, never
// concatenated, so that no setting can add an element.
func AuthnRequest(r Request) ([]byte, error) {
	if r.ID == "" || r.SPEntityID == "" || r.ACSURL == "" || r.SSOURL == "" {
		return nil, errors.New("saml: the request needs an id, an entity id and two addresses")
	}
	now := r.Now
	if now.IsZero() {
		now = time.Now()
	}
	var b bytes.Buffer
	attr := func(name, value string) {
		b.WriteString(" " + name + `="`)
		_ = xml.EscapeText(&b, []byte(value))
		b.WriteString(`"`)
	}
	b.WriteString(`<samlp:AuthnRequest xmlns:samlp="` + nsProtocol + `" xmlns:saml="` + nsAssertion + `"`)
	attr("ID", r.ID)
	attr("Version", "2.0")
	attr("IssueInstant", now.UTC().Format("2006-01-02T15:04:05Z"))
	attr("Destination", r.SSOURL)
	attr("AssertionConsumerServiceURL", r.ACSURL)
	attr("ProtocolBinding", BindingPost)
	if r.ForceAuthn {
		attr("ForceAuthn", "true")
	}
	b.WriteString(`><saml:Issuer>`)
	_ = xml.EscapeText(&b, []byte(r.SPEntityID))
	b.WriteString(`</saml:Issuer><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`)
	return b.Bytes(), nil
}

// RedirectURL returns the address that sends the browser to the provider with
// the request (HTTP-Redirect binding: deflated, then base64) and the relay
// state. Parameters that the address of the provider has stay.
func RedirectURL(sso string, request []byte, relayState string) (string, error) {
	u, err := url.Parse(sso)
	if err != nil || u.Host == "" {
		return "", errors.New("saml: bad single sign-on address")
	}
	var z bytes.Buffer
	w, err := flate.NewWriter(&z, flate.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(request); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(z.Bytes()))
	q.Set("RelayState", relayState)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
