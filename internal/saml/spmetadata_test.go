package saml_test

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/saml"
)

type spDescriptor struct {
	XMLName  xml.Name `xml:"EntityDescriptor"`
	EntityID string   `xml:"entityID,attr"`
	SP       struct {
		AuthnRequestsSigned  string   `xml:"AuthnRequestsSigned,attr"`
		WantAssertionsSigned string   `xml:"WantAssertionsSigned,attr"`
		NameIDFormats        []string `xml:"NameIDFormat"`
		ACS                  []struct {
			Binding  string `xml:"Binding,attr"`
			Location string `xml:"Location,attr"`
			Index    string `xml:"index,attr"`
		} `xml:"AssertionConsumerService"`
	} `xml:"SPSSODescriptor"`
}

func TestSPMetadata(t *testing.T) {
	entity := `https://id.example.com/t/acme/saml/okta/metadata?a=1&b="2"`
	doc, err := saml.SPMetadata(entity, "https://id.example.com/t/acme/login/saml/okta/acs")
	if err != nil {
		t.Fatal(err)
	}
	var d spDescriptor
	if err := xml.Unmarshal(doc, &d); err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	if d.EntityID != entity || d.SP.AuthnRequestsSigned != "false" || d.SP.WantAssertionsSigned != "true" || len(d.SP.NameIDFormats) != 2 ||
		len(d.SP.ACS) != 1 || d.SP.ACS[0].Binding != saml.BindingPost || d.SP.ACS[0].Location != "https://id.example.com/t/acme/login/saml/okta/acs" || d.SP.ACS[0].Index != "0" {
		t.Errorf("descriptor %+v\n%s", d, doc)
	}
	if !strings.HasPrefix(string(doc), "<?xml") {
		t.Error("no XML declaration")
	}
	// What Tugra publishes, Tugra can read as the metadata of a service provider
	// only: it is not the metadata of an identity provider.
	if _, err := saml.ParseIdPMetadata(doc, time.Now()); err == nil {
		t.Error("service provider metadata was read as an identity provider")
	}
	for _, bad := range [][2]string{{"", "x"}, {"x", ""}} {
		if _, err := saml.SPMetadata(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
