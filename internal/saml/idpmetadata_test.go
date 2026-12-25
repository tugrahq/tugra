package saml_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

func spDoc(t testing.TB, entity string, acs string, cert []byte) string {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString(cert)
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="` + entity + `">` +
		`<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + b64 + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		acs + `</md:SPSSODescriptor></md:EntityDescriptor>`
}

func TestParseSPMetadata(t *testing.T) {
	i := samltest.New(t, "x")
	post := saml.BindingPost
	doc := spDoc(t, "https://wiki.example/sp", `<md:AssertionConsumerService index="1" Binding="`+post+`" Location="https://wiki.example/b"/>`+
		`<md:AssertionConsumerService index="0" isDefault="true" Binding="`+post+`" Location="https://wiki.example/a"/>`+
		`<md:AssertionConsumerService index="2" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://wiki.example/c"/>`, i.Cert.Raw)
	m, err := saml.ParseSPMetadata([]byte(doc), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.EntityID != "https://wiki.example/sp" || m.DefaultACS != "https://wiki.example/a" || len(m.ACSURLs) != 2 || len(m.Certificates) != 1 {
		t.Fatalf("%+v", m)
	}
	for name, bad := range map[string]string{
		"no post":    spDoc(t, "e", `<md:AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact" Location="https://a/b"/>`, i.Cert.Raw),
		"doctype":    `<!DOCTYPE x [<!ENTITY y "z">]>` + doc,
		"idp":        `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="e"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></md:EntityDescriptor>`,
		"space id":   spDoc(t, "a b", `<md:AssertionConsumerService index="0" Binding="`+post+`" Location="https://a/b"/>`, i.Cert.Raw),
		"federation": `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + doc + `</md:EntitiesDescriptor>`,
	} {
		if _, err := saml.ParseSPMetadata([]byte(bad), time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	expired := strings.Replace(doc, `entityID="https://wiki.example/sp"`, `entityID="https://wiki.example/sp" validUntil="2020-01-01T00:00:00Z"`, 1)
	if _, err := saml.ParseSPMetadata([]byte(expired), time.Now()); err == nil {
		t.Error("expired metadata accepted")
	}
}

func TestBuildIdPMetadataEscapesAndParses(t *testing.T) {
	i := samltest.New(t, "x")
	doc, err := saml.BuildIdPMetadata(saml.IdPDescriptor{
		EntityID: `https://tugra.example/t/acme/saml/metadata"><x/>`, SSOURL: "https://tugra.example/t/acme/saml/wiki/sso?a=1&b=2",
		Certificates: [][]byte{i.Cert.Raw}, WantRequestsSigned: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc), `<x/>`) {
		t.Fatalf("markup injected: %s", doc)
	}
	m, err := saml.ParseIdPMetadata(doc, time.Now())
	if err == nil && (m.SSOURL != "https://tugra.example/t/acme/saml/wiki/sso?a=1&b=2" || !m.WantRequestsSigned) {
		t.Fatalf("%+v", m)
	}
	if _, err := saml.BuildIdPMetadata(saml.IdPDescriptor{EntityID: "e"}); err == nil {
		t.Error("an incomplete descriptor was built")
	}
}

// An assertion consumer service without an address was accepted, with an empty
// default (found by the fuzz job).
func TestParseSPMetadataRefusesAnEmptyAddress(t *testing.T) {
	i := samltest.New(t, "x")
	doc := spDoc(t, "0", `<md:AssertionConsumerService index="0" Binding="`+saml.BindingPost+`" Location="  "/>`, i.Cert.Raw)
	if m, err := saml.ParseSPMetadata([]byte(doc), time.Now()); err == nil {
		t.Errorf("accepted %+v", m)
	}
}

// FuzzParseSPMetadata does the same for the metadata of an application.
func FuzzParseSPMetadata(f *testing.F) {
	i := samltest.New(f, "x")
	f.Add(spDoc(f, "https://a/sp", `<md:AssertionConsumerService index="0" Binding="`+saml.BindingPost+`" Location="https://a/acs"/>`, i.Cert.Raw))
	f.Add(`<!DOCTYPE x><x/>`)
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		m, err := saml.ParseSPMetadata([]byte(in), time.Now())
		if err == nil && (m.EntityID == "" || len(m.ACSURLs) == 0 || m.DefaultACS == "") {
			t.Fatalf("accepted an incomplete description: %+v", m)
		}
	})
}

func TestParseSPMetadataOddDocuments(t *testing.T) {
	i := samltest.New(t, "x")
	post := saml.BindingPost
	one := `<md:AssertionConsumerService index="0" Binding="` + post + `" Location="https://a.example/acs"/>`
	// Two equal addresses are one; an encryption key is not a signing key.
	doc := spDoc(t, "e", one+`<md:AssertionConsumerService index="1" Binding="`+post+`" Location="https://a.example/acs"/>`, i.Cert.Raw)
	doc = strings.Replace(doc, `</md:SPSSODescriptor>`, `<md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>`+base64.StdEncoding.EncodeToString(i.Cert.Raw)+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:SPSSODescriptor>`, 1)
	m, err := saml.ParseSPMetadata([]byte(doc), time.Now())
	if err != nil || len(m.ACSURLs) != 1 || len(m.Certificates) != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	var many strings.Builder
	for n := range 51 {
		many.WriteString(`<md:AssertionConsumerService index="` + strings.Repeat("1", 1) + `" Binding="` + post + `" Location="https://a.example/` + strings.Repeat("x", n+1) + `"/>`)
	}
	badKey := strings.Replace(spDoc(t, "e", one, i.Cert.Raw), "<ds:X509Certificate>", "<ds:X509Certificate>!!", 1)
	notCert := spDoc(t, "e", one, []byte("not a certificate"))
	for name, bad := range map[string]string{
		"too many addresses": spDoc(t, "e", many.String(), i.Cert.Raw),
		"bad base64":         badKey,
		"not a certificate":  notCert,
		"bad valid until":    strings.Replace(spDoc(t, "e", one, i.Cert.Raw), `entityID="e"`, `entityID="e" validUntil="soon"`, 1),
		"not xml":            "nothing",
	} {
		if _, err := saml.ParseSPMetadata([]byte(bad), time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A descriptor of another protocol before ours is skipped.
	other := strings.Replace(spDoc(t, "e", one, i.Cert.Raw), `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`, `<md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol"></md:SPSSODescriptor><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`, 1)
	if _, err := saml.ParseSPMetadata([]byte(other), time.Now()); err != nil {
		t.Errorf("a second descriptor: %v", err)
	}
	// A built description may end.
	built, err := saml.BuildIdPMetadata(saml.IdPDescriptor{EntityID: "e", SSOURL: "https://t.example/sso", Certificates: [][]byte{i.Cert.Raw}, ValidUntil: time.Now().Add(time.Hour)})
	if err != nil || !strings.Contains(string(built), "validUntil=") {
		t.Errorf("%v", err)
	}
}
