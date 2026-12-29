package saml_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

func TestWeakCertificatesAreNotTrusted(t *testing.T) {
	weak := weakIdP(t, "https://idp.example/entity")
	strong := idp(t)
	ec := samltest.NewKey(t, "x", true)
	if !saml.WeakKey(weak.Cert) || saml.WeakKey(strong.Cert) || saml.WeakKey(ec.Cert) {
		t.Fatal("WeakKey is wrong")
	}

	// Metadata: a weak certificate is left out, and one with no other is refused.
	m, err := saml.ParseIdPMetadata([]byte(weak.MetadataXML(strong.Cert.Raw)), now)
	if err != nil || len(m.Certificates) != 1 || string(m.Certificates[0]) != string(strong.Cert.Raw) {
		t.Fatalf("mixed: %v, %d certificates", err, len(m.Certificates))
	}
	if _, err := saml.ParseIdPMetadata([]byte(weak.MetadataXML()), now); !errors.Is(err, saml.ErrWeakKey) {
		t.Fatalf("weak only: %v", err)
	}

	// A response: the signature of a weak certificate verifies nothing, also
	// next to a strong one, with or without the certificate in the response.
	response := samltest.Encode(weak.Response(opts()))
	set := settings(weak)
	if _, err := saml.Validate(set, response, reqID); !errors.Is(err, saml.ErrWeakKey) {
		t.Fatalf("weak only: %v", err)
	}
	set.Certificates = append(set.Certificates, strong.Cert)
	if _, err := saml.Validate(set, response, reqID); !errors.Is(err, saml.ErrSignature) {
		t.Fatalf("weak next to strong: %v", err)
	}
}

func TestWeakCertificateDoesNotVerifyARequest(t *testing.T) {
	weak := weakIdP(t, "x")
	q := "SAMLRequest=abc&SigAlg=" + url.QueryEscape(saml.SigAlgRSASHA256)
	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, weak.Key.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	q += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	if err := saml.VerifyRedirectSignature(q, []*x509.Certificate{weak.Cert}); err == nil {
		t.Fatal("a weak key verified a request")
	}
}

func TestWeakCertificateInTheMetadataOfAnApplication(t *testing.T) {
	doc := func(certs ...*samltest.IdP) []byte {
		var keys strings.Builder
		for _, c := range certs {
			keys.WriteString(`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` +
				base64.StdEncoding.EncodeToString(c.Cert.Raw) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`)
		}
		return []byte(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example/e"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
			keys.String() + `<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>`)
	}
	weak, strong := weakIdP(t, "x"), idp(t)
	d, err := saml.ParseSPMetadata(doc(weak, strong), now)
	if err != nil || len(d.Certificates) != 1 {
		t.Fatalf("mixed: %v, %d certificates", err, len(d.Certificates))
	}
	if _, err := saml.ParseSPMetadata(doc(weak), now); !errors.Is(err, saml.ErrWeakKey) {
		t.Fatalf("weak only: %v", err)
	}
}

// weakIdP makes a provider whose RSA key is too short to be trusted.
func weakIdP(t *testing.T, entityID string) *samltest.IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		t.Fatal(err)
	}
	return samltest.FromKey(t, entityID, key)
}
