package saml_test

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

const (
	acs   = "https://id.example.com/t/acme/login/saml/corp/acs"
	sp    = "https://id.example.com/t/acme/saml/corp/metadata"
	reqID = "_request1"
)

var now = time.Date(2027, 1, 5, 12, 0, 0, 0, time.UTC)

func idp(t *testing.T) *samltest.IdP { return samltest.New(t, "https://idp.example/entity") }

func settings(i *samltest.IdP, more ...*x509.Certificate) saml.Settings {
	return saml.Settings{
		IdPEntityID: i.EntityID, SPEntityID: sp, ACSURL: acs,
		Certificates: append([]*x509.Certificate{i.Cert}, more...),
		Now:          func() time.Time { return now },
	}
}

func opts() samltest.Options {
	return samltest.Options{Now: now, ACS: acs, Audience: sp, InResponseTo: reqID, Attributes: map[string][]string{"mail": {"ada@example.com"}, "displayName": {"Ada Lovelace"}}}
}

func validate(t *testing.T, i *samltest.IdP, xml []byte) (saml.Assertion, error) {
	t.Helper()
	return saml.Validate(settings(i), samltest.Encode(xml), reqID)
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func TestValid(t *testing.T) {
	i := idp(t)
	for name, mod := range map[string]func(*samltest.Options){
		"signed assertion":                func(o *samltest.Options) {},
		"signed response":                 func(o *samltest.Options) { o.SignResponse = true },
		"both signed":                     func(o *samltest.Options) { o.SignResponse, o.SignAssertion = true, true },
		"sha-512":                         func(o *samltest.Options) { o.Method = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" },
		"transient name id":               func(o *samltest.Options) { o.Format = samltest.FormatTrans; o.NameID = "_t9" },
		"clock skew inside the allowance": func(o *samltest.Options) { o.Now = now.Add(30 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			o := opts()
			mod(&o)
			a, err := validate(t, i, i.Response(o))
			if err != nil {
				t.Fatal(err)
			}
			if a.ID == "" || a.NameID == "" || a.ExpiresAt.Before(now) {
				t.Fatalf("assertion = %+v", a)
			}
			if got, _ := a.Attribute("mail"); got != "ada@example.com" {
				t.Fatalf("mail = %q", got)
			}
		})
	}
}

func TestValidECDSAAndRollover(t *testing.T) {
	ec := samltest.NewKey(t, "https://idp.example/entity", true)
	if _, err := validate(t, ec, ec.Response(opts())); err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	// During a rollover the stored list has the old and the new certificate,
	// and a response signed by either is accepted.
	old, next := samltest.NewKey(t, "https://idp.example/entity", false), samltest.NewKey(t, "https://idp.example/entity", false)
	set := settings(old, next.Cert)
	for _, signer := range []*samltest.IdP{old, next} {
		if _, err := saml.Validate(set, samltest.Encode(signer.Response(opts())), reqID); err != nil {
			t.Fatalf("rollover: %v", err)
		}
	}
	// A third key that is not in the list is not accepted.
	other := samltest.NewKey(t, "https://idp.example/entity", false)
	_, err := saml.Validate(set, samltest.Encode(other.Response(opts())), reqID)
	wantErr(t, err, saml.ErrSignature)
}

func TestRefused(t *testing.T) {
	i := idp(t)
	cases := []struct {
		name string
		mod  func(*samltest.Options)
		want error
	}{
		{"unsigned", func(o *samltest.Options) { o.Unsigned = true }, saml.ErrSignature},
		{"sha-1 signature", func(o *samltest.Options) { o.Method = samltest.SigSHA1 }, saml.ErrUnsupported},
		{"wrong issuer", func(o *samltest.Options) { o.Issuer = "https://evil.example/entity" }, saml.ErrIssuer},
		{"wrong audience", func(o *samltest.Options) { o.Audience = "https://other.example/sp" }, saml.ErrAudience},
		{"no audience restriction", func(o *samltest.Options) { o.OmitAudience = true }, saml.ErrAudience},
		{"wrong destination", func(o *samltest.Options) { o.Destination = "https://id.example.com/t/other/login/saml/corp/acs" }, saml.ErrDestination},
		{"no destination", func(o *samltest.Options) { o.OmitDestination = true }, saml.ErrDestination},
		{"wrong recipient", func(o *samltest.Options) { o.Recipient = "https://id.example.com/t/other/login/saml/corp/acs" }, saml.ErrDestination},
		{"another request", func(o *samltest.Options) { o.InResponseTo = "_another" }, saml.ErrInResponseTo},
		{"no InResponseTo (IdP-initiated)", func(o *samltest.Options) { o.OmitInResponseTo = true }, saml.ErrInResponseTo},
		{"expired", func(o *samltest.Options) { o.Now = now.Add(-time.Hour) }, saml.ErrExpired},
		{"not yet valid", func(o *samltest.Options) { o.Now = now.Add(time.Hour) }, saml.ErrExpired},
		{"valid for too long", func(o *samltest.Options) { o.After = 30 * time.Hour }, saml.ErrExpired},
		{"status is not success", func(o *samltest.Options) { o.Status = "urn:oasis:names:tc:SAML:2.0:status:Responder" }, saml.ErrStatus},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := opts()
			c.mod(&o)
			_, err := validate(t, i, i.Response(o))
			wantErr(t, err, c.want)
		})
	}
}

func TestExpiredCertificate(t *testing.T) {
	i := samltest.NewExpired(t, "https://idp.example/entity")
	_, err := validate(t, i, i.Response(opts()))
	wantErr(t, err, saml.ErrSignature)
}

func TestTampered(t *testing.T) {
	i := idp(t)
	for name, xml := range map[string]func([]byte) []byte{
		"name id": func(b []byte) []byte {
			return bytes.Replace(b, []byte("ada@example.com</saml:NameID>"), []byte("root@example.com</saml:NameID>"), 1)
		},
		"attribute": func(b []byte) []byte { return bytes.Replace(b, []byte("Ada Lovelace"), []byte("Eve Mallory"), 1) },
		"audience": func(b []byte) []byte {
			return bytes.Replace(b, []byte("<saml:Audience>"), []byte("<saml:Audience>x"), 1)
		},
	} {
		for _, signed := range []string{"assertion", "response"} {
			t.Run(name+" in a signed "+signed, func(t *testing.T) {
				o := opts()
				o.SignResponse, o.SignAssertion = signed == "response", signed == "assertion"
				good := i.Response(o)
				bad := xml(good)
				if bytes.Equal(good, bad) {
					t.Fatal("the test did not change anything")
				}
				_, err := validate(t, i, bad)
				wantErr(t, err, saml.ErrSignature)
			})
		}
	}
}

func TestNameIDComment(t *testing.T) {
	i := idp(t)
	good := i.Response(opts())
	// A comment that leaves the text as it was is not signed over (the
	// canonical form drops it), and must not change what is read.
	same := bytes.Replace(good, []byte(">ada@example.com</saml:NameID>"), []byte(">ada@<!-- x -->example.com</saml:NameID>"), 1)
	a, err := validate(t, i, same)
	if err != nil {
		t.Fatal(err)
	}
	if a.NameID != "ada@example.com" {
		t.Fatalf("name id = %q", a.NameID)
	}
	// The truncation attack: text after a comment that a parser that reads the
	// first text node only would drop. The signed text is different, so the
	// signature does not verify.
	evil := bytes.Replace(good, []byte(">ada@example.com</saml:NameID>"), []byte(">ada@example.com<!---->.evil.example</saml:NameID>"), 1)
	_, err = validate(t, i, evil)
	wantErr(t, err, saml.ErrSignature)
	// A comment in front: the signed text is what follows.
	evil = bytes.Replace(good, []byte(">ada@example.com</saml:NameID>"), []byte(">root@<!---->ada@example.com</saml:NameID>"), 1)
	_, err = validate(t, i, evil)
	wantErr(t, err, saml.ErrSignature)
}

// The signature wrapping corpus: documents in which a valid signature covers
// something other than what the service provider reads.
func TestSignatureWrapping(t *testing.T) {
	i := idp(t)
	evil := func() *etree.Element {
		o := opts()
		o.NameID, o.AssertionID = "root@example.com", "_evil"
		return samltest.Parse(i.AssertionXML(o))
	}
	// signedAssertion is a valid, signed assertion of the person ada.
	signedAssertion := func() *etree.Element {
		return samltest.Parse(string(i.Response(opts()))).SelectElement("Assertion")
	}
	response := func(children ...*etree.Element) []byte {
		r := samltest.Parse(i.ResponseXML(opts(), ""))
		for _, c := range children {
			r.AddChild(c)
		}
		return samltest.Bytes(r)
	}
	wrap := func(inner *etree.Element, tag string) *etree.Element {
		w := etree.NewElement(tag)
		w.AddChild(inner)
		return w
	}
	cases := map[string][]byte{
		// The evil assertion is read first, the signed one is next to it.
		"evil before the signed assertion": response(evil(), signedAssertion()),
		"evil after the signed assertion":  response(signedAssertion(), evil()),
		// The signed assertion hidden in Advice of the evil one, or in
		// Extensions of the response (classic XSW).
		"signed assertion inside the advice of an evil one": func() []byte {
			e := evil()
			e.AddChild(wrap(signedAssertion(), "Advice"))
			return response(e)
		}(),
		"signed assertion inside extensions": func() []byte {
			return response(wrap(signedAssertion(), "Extensions"), evil())
		}(),
		// The signed assertion hidden in the Object of a signature, evil one has its ID.
		"signed assertion inside a signature object, evil one with the same ID": func() []byte {
			s := signedAssertion()
			e := evil()
			e.CreateAttr("ID", s.SelectAttrValue("ID", ""))
			e.RemoveAttr("ID")
			e.CreateAttr("ID", s.SelectAttrValue("ID", ""))
			obj := etree.NewElement("Object")
			obj.AddChild(s)
			e.AddChild(obj)
			return response(e)
		}(),
		// An unsigned second assertion next to a validly signed response.
		"signed response with an extra unsigned assertion": func() []byte {
			o := opts()
			o.SignResponse = true
			r := samltest.Parse(string(i.Response(o)))
			r.AddChild(evil())
			return samltest.Bytes(r)
		}(),
		// Both assertions have the same ID.
		"duplicate ids": func() []byte {
			s := signedAssertion()
			e := evil()
			e.RemoveAttr("ID")
			e.CreateAttr("ID", s.SelectAttrValue("ID", ""))
			return response(s, e)
		}(),
		// The root is an assertion, not a response.
		"assertion as the root": samltest.Bytes(signedAssertion()),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			a, err := validate(t, i, doc)
			if err == nil {
				t.Fatalf("accepted, name id %q", a.NameID)
			}
			wantErr(t, err, saml.ErrStructure)
		})
	}
}

// Documents with exactly one assertion, where the signature check itself has
// to refuse: the scan cannot help here.
func TestSignatureWrappingOneAssertion(t *testing.T) {
	i := idp(t)
	response := func(children ...*etree.Element) []byte {
		r := samltest.Parse(i.ResponseXML(opts(), ""))
		for _, c := range children {
			r.AddChild(c)
		}
		return samltest.Bytes(r)
	}
	signed := samltest.Parse(string(i.Response(opts()))).SelectElement("Assertion")
	o := opts()
	o.NameID, o.AssertionID = "root@example.com", "_evil"
	evil := samltest.Parse(i.AssertionXML(o))
	cases := map[string][]byte{
		// The only assertion is the signed one, but it is not a child of the response.
		"signed assertion inside extensions": func() []byte {
			w := etree.NewElement("Extensions")
			w.AddChild(signed.Copy())
			return response(w)
		}(),
		// The signature of the person ada on the assertion of root.
		"signature of another assertion": func() []byte {
			e := evil.Copy()
			e.AddChild(signed.SelectElement("Signature").Copy())
			return response(e)
		}(),
		// The same, with the reference pointing at the ID of the evil assertion.
		"signature with a reference to the evil id": func() []byte {
			e := evil.Copy()
			sig := signed.SelectElement("Signature").Copy()
			sig.FindElement("//Reference").CreateAttr("URI", "#_evil")
			e.AddChild(sig)
			return response(e)
		}(),
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			a, err := validate(t, i, doc)
			if err == nil {
				t.Fatalf("accepted, name id %q", a.NameID)
			}
			wantErr(t, err, saml.ErrSignature)
		})
	}
}

func TestSignedByAnAttacker(t *testing.T) {
	i, attacker := idp(t), samltest.NewKey(t, "https://idp.example/entity", false)
	// Correct in every way, signed with a key that is not stored: the key info
	// in the signature does not make it trusted.
	_, err := validate(t, i, attacker.Response(opts()))
	wantErr(t, err, saml.ErrSignature)
}

func TestMalformed(t *testing.T) {
	i := idp(t)
	good := i.Response(opts())
	set := settings(i)
	enc := samltest.Encode
	for name, in := range map[string]string{
		"empty":                      "",
		"not base64":                 "!!!not base64!!!",
		"not xml":                    enc([]byte("hello")),
		"oversized":                  strings.Repeat("A", saml.MaxResponse+1),
		"external entity":            enc([]byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&x;</samlp:Response>`)),
		"internal entity":            enc([]byte(`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&b;</samlp:Response>`)),
		"doctype in a real response": enc(bytes.Replace(good, []byte("<samlp:Response"), []byte(`<!DOCTYPE samlp:Response><samlp:Response`), 1)),
		"processing instruction":     enc(bytes.Replace(good, []byte("<samlp:Response"), []byte(`<?xml-stylesheet href="x"?><samlp:Response`), 1)),
		"deep nesting":               enc([]byte(strings.Repeat("<a>", 100) + strings.Repeat("</a>", 100))),
		"truncated":                  enc(good[:len(good)/2]),
		"utf-16 declared":            enc(bytes.Replace(good, []byte("<samlp:Response"), []byte("<?xml version=\"1.0\" encoding=\"UTF-16\"?><samlp:Response"), 1)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := saml.Validate(set, in, reqID)
			if err == nil {
				t.Fatal("accepted")
			}
		})
	}
	// Many elements.
	var many bytes.Buffer
	many.WriteString(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">`)
	for n := 0; n < 21000; n++ {
		many.WriteString("<a/>")
	}
	many.WriteString("</samlp:Response>")
	_, err := saml.Validate(set, enc(many.Bytes()), reqID)
	wantErr(t, err, saml.ErrMalformed)
}

func TestEncryptedAssertionIsNotSupported(t *testing.T) {
	i := idp(t)
	doc := i.ResponseXML(opts(), `<saml:EncryptedAssertion><x/></saml:EncryptedAssertion>`)
	_, err := validate(t, i, []byte(doc))
	wantErr(t, err, saml.ErrUnsupported)
}

func TestSettingsAreRequired(t *testing.T) {
	i := idp(t)
	good := samltest.Encode(i.Response(opts()))
	for name, mod := range map[string]func(*saml.Settings){
		"no entity id":    func(s *saml.Settings) { s.IdPEntityID = "" },
		"no audience":     func(s *saml.Settings) { s.SPEntityID = "" },
		"no acs":          func(s *saml.Settings) { s.ACSURL = "" },
		"no certificates": func(s *saml.Settings) { s.Certificates = nil },
	} {
		s := settings(i)
		mod(&s)
		if _, err := saml.Validate(s, good, reqID); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := saml.Validate(settings(i), good, ""); err == nil {
		t.Fatal("accepted without a request id")
	}
}

func TestLineBreaksInBase64(t *testing.T) {
	i := idp(t)
	enc := samltest.Encode(i.Response(opts()))
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc)
	if _, err := saml.Validate(settings(i), b.String(), reqID); err != nil {
		t.Fatal(err)
	}
	// A compressed document is the redirect binding, not the POST binding.
	if _, err := saml.Validate(settings(i), base64.StdEncoding.EncodeToString([]byte{0x4b, 0x4c}), reqID); err == nil {
		t.Fatal("accepted")
	}
}
