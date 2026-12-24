package saml_test

import (
	"encoding/base64"
	"testing"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

// FuzzValidate feeds the entry of the response checks with whatever comes. It
// must not panic and must not hang. A document that is accepted has to be one
// that the stored certificate signed: only mutations that do not change the
// signed content (white space between elements, comments) may pass, and they
// name the same subject.
func FuzzValidate(f *testing.F) {
	i := samltest.New(f, "https://idp.example/entity")
	o := opts()
	good := i.Response(o)
	f.Add(samltest.Encode(good))
	o.SignResponse, o.SignAssertion = true, true
	f.Add(samltest.Encode(i.Response(o)))
	f.Add(base64.StdEncoding.EncodeToString([]byte(`<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>`)))
	f.Add("")
	f.Add("PA==")
	set := settings(i)
	f.Fuzz(func(t *testing.T, in string) {
		a, err := saml.Validate(set, in, reqID)
		if err == nil && a.NameID != "ada@example.com" {
			t.Fatalf("accepted a response for %q", a.NameID)
		}
	})
}

// FuzzParseIdPMetadata does the same for the metadata of a provider.
func FuzzParseIdPMetadata(f *testing.F) {
	i := samltest.New(f, "https://idp.example/entity")
	f.Add(i.MetadataXML())
	f.Add(`<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"/>`)
	f.Add(`<!DOCTYPE x><x/>`)
	f.Fuzz(func(t *testing.T, in string) {
		m, err := saml.ParseIdPMetadata([]byte(in), now)
		if err == nil && (m.EntityID == "" || m.SSOURL == "" || len(m.Certificates) == 0) {
			t.Fatalf("accepted an incomplete description: %+v", m)
		}
	})
}
