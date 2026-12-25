package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
)

// SPMetadata is the metadata of Tugra as a service provider, for the
// administrator of the identity provider to import. It has the entity id, the
// assertion consumer service with the POST binding, and the wish for signed
// assertions. Requests are not signed, so there is no certificate in it.
func SPMetadata(entityID, acsURL string) ([]byte, error) {
	if entityID == "" || acsURL == "" {
		return nil, errors.New("saml: the metadata needs an entity id and an address")
	}
	var b bytes.Buffer
	attr := func(name, value string) {
		b.WriteString(" " + name + `="`)
		_ = xml.EscapeText(&b, []byte(value))
		b.WriteString(`"`)
	}
	b.WriteString(xml.Header)
	b.WriteString(`<md:EntityDescriptor xmlns:md="` + nsMetadata + `"`)
	attr("entityID", entityID)
	b.WriteString(`><md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="` + nsProtocol + `">`)
	b.WriteString(`<md:NameIDFormat>` + FormatEmail + `</md:NameIDFormat>`)
	b.WriteString(`<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>`)
	b.WriteString(`<md:AssertionConsumerService index="0" isDefault="true"`)
	attr("Binding", BindingPost)
	attr("Location", acsURL)
	b.WriteString(`/></md:SPSSODescriptor></md:EntityDescriptor>`)
	return b.Bytes(), nil
}
