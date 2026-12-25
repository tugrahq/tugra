package saml_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

func TestParseMetadata(t *testing.T) {
	i := idp(t)
	other := samltest.NewKey(t, "x", true)
	m, err := saml.ParseIdPMetadata([]byte(i.MetadataXML(other.Cert.Raw, i.Cert.Raw)), now)
	if err != nil {
		t.Fatal(err)
	}
	if m.EntityID != i.EntityID || m.SSOURL != i.SSOURL || len(m.Certificates) != 2 || !m.ValidUntil.IsZero() {
		t.Fatalf("metadata = %+v", m)
	}
	certs, err := saml.ParseCertificates(m.Certificates)
	if err != nil || len(certs) != 2 {
		t.Fatalf("certificates: %v", err)
	}
	// What the metadata gives is what verifies a response.
	set := settings(i)
	set.Certificates = certs
	if _, err := saml.Validate(set, samltest.Encode(i.Response(opts())), reqID); err != nil {
		t.Fatal(err)
	}
}

func TestParseMetadataValidUntil(t *testing.T) {
	i := idp(t)
	with := func(until string) []byte {
		return []byte(strings.Replace(i.MetadataXML(), `entityID=`, `validUntil="`+until+`" entityID=`, 1))
	}
	if m, err := saml.ParseIdPMetadata(with(now.Add(time.Hour).Format(time.RFC3339)), now); err != nil || m.ValidUntil.IsZero() {
		t.Fatalf("valid: %v %+v", err, m)
	}
	if _, err := saml.ParseIdPMetadata(with(now.Add(-time.Hour).Format(time.RFC3339)), now); !errors.Is(err, saml.ErrMetadataExpired) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := saml.ParseIdPMetadata(with("tomorrow"), now); err == nil {
		t.Fatal("accepted a validUntil that is no time")
	}
}

func TestParseMetadataRefused(t *testing.T) {
	i := idp(t)
	good := i.MetadataXML()
	b64 := base64.StdEncoding.EncodeToString(i.Cert.Raw)
	for name, doc := range map[string]string{
		"empty":                           "",
		"not xml":                         "metadata",
		"federation":                      `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + good + `</md:EntitiesDescriptor>`,
		"doctype":                         strings.Replace(good, "<md:EntityDescriptor", `<!DOCTYPE x [<!ENTITY e "e">]><md:EntityDescriptor`, 1),
		"no entity id":                    strings.Replace(good, `entityID="`+i.EntityID+`"`, "", 1),
		"entity id with a space":          strings.Replace(good, `entityID="`+i.EntityID+`"`, `entityID="a b"`, 1),
		"no redirect binding":             strings.Replace(good, "HTTP-Redirect", "HTTP-Artifact", 1),
		"no certificate":                  strings.Replace(good, b64, "", 1),
		"broken certificate":              strings.Replace(good, b64, "AAAA", 1),
		"not base64":                      strings.Replace(good, b64, "%%%", 1),
		"encryption key only":             strings.Replace(good, `use="signing"`, `use="encryption"`, 1),
		"no idp descriptor":               strings.Replace(good, "IDPSSODescriptor", "SPSSODescriptor", 2),
		"other protocol":                  strings.Replace(good, "urn:oasis:names:tc:SAML:2.0:protocol", "urn:oasis:names:tc:SAML:1.1:protocol", 1),
		"login address with user info":    strings.Replace(good, `Location="`+i.SSOURL+`"`, `Location="https://user@idp.example/sso"`, 1),
		"login address that is not a url": strings.Replace(good, `Location="`+i.SSOURL+`"`, `Location="javascript:alert(1)"`, 1),
		"oversized":                       good + strings.Repeat(" ", saml.MaxMetadata),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := saml.ParseIdPMetadata([]byte(doc), now); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestCheckSSOURL(t *testing.T) {
	for _, ok := range []string{"https://idp.example/sso", "https://idp.example:8443/sso?x=1", "http://localhost/sso"} {
		if err := saml.CheckSSOURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://idp.example", "https://", "https://u:p@idp.example/", "https://idp.example/#x", "https://idp.example/a b", "//idp.example/sso", "https://idp.example/é"} {
		if err := saml.CheckSSOURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
