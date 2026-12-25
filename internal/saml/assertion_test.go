package saml_test

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

const (
	tugra = "https://id.example.com/t/acme/saml/metadata"
	app   = "https://wiki.example.com/sp"
	appAC = "https://wiki.example.com/acs"
)

func issued(i *samltest.IdP, mode string) saml.IssuedAssertion {
	return saml.IssuedAssertion{
		Issuer: tugra, Audience: app, ACS: appAC, InResponseTo: "_req1",
		NameID: "7b9c0f3e-0000-4000-8000-000000000001", NameIDFormat: saml.FormatPersistent,
		Attributes: []saml.ReleasedAttribute{{Name: "mail", Values: []string{"ada@example.com"}}, {Name: "role", Values: []string{"a", "b"}, URIFormat: true, FriendlyName: "Roles"}},
		Now:        now, AuthnInstant: now.Add(-time.Minute), SessionNotOnOrAfter: now.Add(8 * time.Hour), SessionIndex: "_sess1",
		Sign: mode, Key: i.Key, Certificate: i.Cert.Raw, CertNotBefore: i.Cert.NotBefore, CertNotAfter: i.Cert.NotAfter,
	}
}

func spSettings(i *samltest.IdP) saml.Settings {
	return saml.Settings{IdPEntityID: tugra, SPEntityID: app, ACSURL: appAC, Certificates: []*x509.Certificate{i.Cert}, Now: func() time.Time { return now }}
}

func TestResponseRoundTripInEverySigningMode(t *testing.T) {
	i := samltest.New(t, tugra)
	for _, mode := range []string{saml.SignAssertion, saml.SignResponse, saml.SignBoth} {
		t.Run(mode, func(t *testing.T) {
			_, doc, err := saml.BuildResponse(issued(i, mode))
			if err != nil {
				t.Fatal(err)
			}
			got, err := saml.Validate(spSettings(i), saml.EncodeResponse(doc), "_req1")
			if err != nil {
				t.Fatalf("%v\n%s", err, doc)
			}
			if got.NameID != "7b9c0f3e-0000-4000-8000-000000000001" || got.NameIDFormat != saml.FormatPersistent || got.SessionIndex != "_sess1" ||
				strings.Join(got.Attributes["role"], ",") != "a,b" || got.Attributes["mail"][0] != "ada@example.com" {
				t.Errorf("%+v", got)
			}
			// One element for each reference, and each reference points at it.
			d := etree.NewDocument()
			if err := d.ReadFromBytes(doc); err != nil {
				t.Fatal(err)
			}
			refs := d.FindElements("//Reference")
			want := map[string]int{saml.SignAssertion: 1, saml.SignResponse: 1, saml.SignBoth: 2}[mode]
			if len(refs) != want {
				t.Fatalf("%d signatures, want %d", len(refs), want)
			}
			for _, r := range refs {
				id := strings.TrimPrefix(r.SelectAttrValue("URI", ""), "#")
				if n := len(d.FindElements("//*[@ID='" + id + "']")); n != 1 || !strings.HasPrefix(id, "_") || len(id) != 33 {
					t.Errorf("reference %q: %d elements", id, n)
				}
			}
		})
	}
}

// With both, the assertion is signed first: it stands on its own signature when
// the one of the response is taken off, and the response stands on its own when
// the one of the assertion is.
func TestBothSignaturesAreIndependentAndInOrder(t *testing.T) {
	i := samltest.New(t, tugra)
	_, doc, err := saml.BuildResponse(issued(i, saml.SignBoth))
	if err != nil {
		t.Fatal(err)
	}
	strip := func(path string) []byte {
		d := etree.NewDocument()
		_ = d.ReadFromBytes(doc)
		s := d.FindElement(path)
		s.Parent().RemoveChild(s)
		out, _ := d.WriteToBytes()
		return out
	}
	if _, err := saml.Validate(spSettings(i), saml.EncodeResponse(strip("/Response/Signature")), "_req1"); err != nil {
		t.Errorf("the assertion does not stand on its own signature: %v", err)
	}
	// Taking the signature off the assertion changes the response, which the
	// signature of the response covers: it is refused, as it must be.
	if _, err := saml.Validate(spSettings(i), saml.EncodeResponse(strip("/Response/Assertion/Signature")), "_req1"); err == nil {
		t.Error("a response with a changed assertion is accepted")
	}
}

func TestReleasedValuesCannotInjectMarkup(t *testing.T) {
	i := samltest.New(t, tugra)
	evil := []string{`</saml:NameID><saml:Evil/>`, `"><x a="`, `&amp;&lt;`, `]]><!--`, `<![CDATA[x]]>`, `a b`, `x</saml:AttributeValue></saml:Attribute><saml:Attribute Name="admin"><saml:AttributeValue>true`}
	for _, v := range evil {
		a := issued(i, saml.SignBoth)
		a.NameID = v
		a.NameIDFormat = ""
		a.Attributes = []saml.ReleasedAttribute{{Name: "mail", Values: []string{v}}}
		_, doc, err := saml.BuildResponse(a)
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		d := etree.NewDocument()
		if err := d.ReadFromBytes(doc); err != nil {
			t.Fatal(err)
		}
		if len(d.FindElements("//Evil"))+len(d.FindElements("//Attribute[@Name='admin']")) != 0 || len(d.FindElements("//Attribute")) != 1 {
			t.Errorf("%q added an element: %s", v, doc)
		}
		var parsed struct {
			Subject struct {
				NameID string `xml:"NameID"`
			} `xml:"Assertion>Subject"`
		}
		if err := xml.Unmarshal(doc, &parsed); err != nil || parsed.Subject.NameID != v {
			t.Errorf("%q came out as %q (%v)", v, parsed.Subject.NameID, err)
		}
	}
}

func TestWhiteSpaceOfTheNameIDIsKept(t *testing.T) {
	i := samltest.New(t, tugra)
	a := issued(i, saml.SignAssertion)
	a.NameID = "  a  b \n"
	_, doc, err := saml.BuildResponse(a)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		NameID string `xml:"Assertion>Subject>NameID"`
	}
	if err := xml.Unmarshal(doc, &parsed); err != nil || parsed.NameID != "  a  b \n" {
		t.Errorf("%q %v", parsed.NameID, err)
	}
}

func TestValuesXMLCannotCarryAreRefused(t *testing.T) {
	i := samltest.New(t, tugra)
	bad := map[string]string{
		"NUL": "a\x00b", "control": "a\x01b", "escape": "a\x1bb", "DEL": "a\x7fb", "lone surrogate": "a\xed\xa0\x80b", "not utf-8": "a\xffb",
		"noncharacter": "a￾b", "C1": "a\u0085b",
	}
	for name, v := range bad {
		for field, mutate := range map[string]func(*saml.IssuedAssertion){
			"name id":         func(a *saml.IssuedAssertion) { a.NameID = v },
			"attribute value": func(a *saml.IssuedAssertion) { a.Attributes[0].Values = []string{v} },
			"attribute name":  func(a *saml.IssuedAssertion) { a.Attributes[0].Name = v },
			"audience":        func(a *saml.IssuedAssertion) { a.Audience = v },
			"session index":   func(a *saml.IssuedAssertion) { a.SessionIndex = v },
			"in response to":  func(a *saml.IssuedAssertion) { a.InResponseTo = v },
		} {
			a := issued(i, saml.SignAssertion)
			mutate(&a)
			if _, _, err := saml.BuildResponse(a); !errors.Is(err, saml.ErrBadValue) {
				t.Errorf("%s in %s: %v", name, field, err)
			}
		}
	}
	long := issued(i, saml.SignAssertion)
	long.Attributes[0].Values = []string{strings.Repeat("a", saml.MaxAttributeValue+1)}
	if _, _, err := saml.BuildResponse(long); !errors.Is(err, saml.ErrBadValue) {
		t.Errorf("a long value: %v", err)
	}
}

func TestExpiredCertificateDoesNotSign(t *testing.T) {
	i := samltest.New(t, tugra)
	a := issued(i, saml.SignAssertion)
	a.Now = i.Cert.NotAfter
	if _, _, err := saml.BuildResponse(a); !errors.Is(err, saml.ErrCertificate) {
		t.Errorf("%v", err)
	}
	a.Now = i.Cert.NotBefore.Add(-time.Hour)
	if _, _, err := saml.BuildResponse(a); !errors.Is(err, saml.ErrCertificate) {
		t.Errorf("not yet valid: %v", err)
	}
	for _, mutate := range []func(*saml.IssuedAssertion){
		func(a *saml.IssuedAssertion) { a.Sign = "none" },
		func(a *saml.IssuedAssertion) { a.Key = nil },
		func(a *saml.IssuedAssertion) { a.NameID = "" },
	} {
		a := issued(i, saml.SignAssertion)
		mutate(&a)
		if _, _, err := saml.BuildResponse(a); err == nil {
			t.Error("an incomplete assertion was built")
		}
	}
}

func TestStatusResponse(t *testing.T) {
	doc, err := saml.BuildStatusResponse(now, appAC, "_req1", tugra, saml.StatusNoPassive, "")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Status struct {
			Code struct {
				Value string `xml:"Value,attr"`
			} `xml:"StatusCode"`
		} `xml:"Status"`
		InResponseTo string `xml:"InResponseTo,attr"`
		Destination  string `xml:"Destination,attr"`
		Assertions   []struct{} `xml:"Assertion"`
	}
	if err := xml.Unmarshal(doc, &r); err != nil || r.Status.Code.Value != saml.StatusNoPassive || r.InResponseTo != "_req1" || r.Destination != appAC || len(r.Assertions) != 0 {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := saml.BuildStatusResponse(now, appAC, "\x00", tugra, saml.StatusNoPassive, ""); !errors.Is(err, saml.ErrBadValue) {
		t.Errorf("%v", err)
	}
}

// --- the request of the application ---

func redirect(t *testing.T, id, issuer, acs, dest string, mutate func(string) string) string {
	t.Helper()
	doc, err := saml.AuthnRequest(saml.Request{ID: id, SPEntityID: issuer, ACSURL: acs, SSOURL: dest, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return redirectOf(t, mutate(string(doc)), "state-1")
}

func redirectOf(t *testing.T, doc, relay string) string {
	t.Helper()
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	_, _ = w.Write([]byte(doc))
	_ = w.Close()
	// The order of the binding: the signature is over it.
	q := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(z.Bytes()))
	if relay != "" {
		q += "&RelayState=" + url.QueryEscape(relay)
	}
	return q
}

func ident(s string) string { return s }

func TestParseSSORequest(t *testing.T) {
	const dest = "https://id.example.com/t/acme/saml/wiki/sso"
	q := redirect(t, "_abc.1-x", app, appAC, dest, ident)
	r, err := saml.ParseSSORequest(q, now, saml.DefaultSkew)
	if err != nil || r.ID != "_abc.1-x" || r.Issuer != app || r.ACSURL != appAC || r.Destination != dest || r.RelayState != "state-1" ||
		r.ForceAuthn || r.IsPassive || !r.AuthnContextOK || r.Signed || !r.AllowCreate {
		t.Fatalf("%+v %v", r, err)
	}
	flags, err := saml.ParseSSORequest(redirect(t, "_a", app, appAC, dest, func(s string) string {
		return strings.Replace(s, `ProtocolBinding`, `ForceAuthn="true" IsPassive="1" ProtocolBinding`, 1)
	}), now, saml.DefaultSkew)
	if err != nil || !flags.ForceAuthn || !flags.IsPassive {
		t.Errorf("%+v %v", flags, err)
	}
	ctx := func(cmp, class string) string {
		return redirect(t, "_a", app, appAC, dest, func(s string) string {
			return strings.Replace(s, `</samlp:AuthnRequest>`, `<samlp:RequestedAuthnContext Comparison="`+cmp+`"><saml:AuthnContextClassRef>`+class+`</saml:AuthnContextClassRef></samlp:RequestedAuthnContext></samlp:AuthnRequest>`, 1)
		})
	}
	for _, tc := range []struct {
		cmp, class string
		ok         bool
	}{{"exact", saml.ClassPasswordProtectedTransport, true}, {"exact", "urn:oasis:names:tc:SAML:2.0:ac:classes:X509", false}, {"better", "urn:x", false}, {"minimum", "urn:x", true}} {
		got, err := saml.ParseSSORequest(ctx(tc.cmp, tc.class), now, saml.DefaultSkew)
		if err != nil || got.AuthnContextOK != tc.ok {
			t.Errorf("%+v: %+v %v", tc, got, err)
		}
	}
}

func TestParseSSORequestRefuses(t *testing.T) {
	const dest = "https://id.example.com/t/acme/saml/wiki/sso"
	doc := func(mutate func(string) string) string { return redirect(t, "_a", app, appAC, dest, mutate) }
	bomb := redirectOf(t, `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">`+strings.Repeat(" ", saml.MaxRequestXML+10)+`</samlp:AuthnRequest>`, "")
	deep := redirectOf(t, strings.Repeat("<a>", 100)+strings.Repeat("</a>", 100), "")
	cases := map[string]string{
		"empty":                "",
		"no request":           "RelayState=x",
		"not base64":           "SAMLRequest=!!!",
		"not deflate":          "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("<x/>"))),
		"doctype":              redirectOf(t, `<!DOCTYPE a [<!ENTITY b "c">]><samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_a" Version="2.0">&b;</samlp:AuthnRequest>`, ""),
		"deflate bomb":         bomb,
		"nesting":              deep,
		"two requests":         doc(ident) + "&SAMLRequest=" + url.QueryEscape("eA=="),
		"two relay states":     doc(ident) + "&RelayState=y",
		"long relay state":     strings.Replace(doc(ident), "state-1", strings.Repeat("a", saml.MaxRelayState+1), 1),
		"control in relay":     strings.Replace(doc(ident), "state-1", "a%00b", 1),
		"signature w/o alg":    doc(ident) + "&Signature=AAAA",
		"query too long":       doc(ident) + "&x=" + strings.Repeat("a", saml.MaxRequestQuery),
		"version 1.1":          doc(func(s string) string { return strings.Replace(s, `Version="2.0"`, `Version="1.1"`, 1) }),
		"id with a colon":      redirect(t, "a:b", app, appAC, dest, ident),
		"id starts with digit": redirect(t, "1abc", app, appAC, dest, ident),
		"id too long":          redirect(t, "_"+strings.Repeat("a", saml.MaxRequestID), app, appAC, dest, ident),
		"id with a space":      redirect(t, "_a b", app, appAC, dest, ident),
		"issued in the future": doc(func(s string) string { return strings.Replace(s, stampOf(now), stampOf(now.Add(time.Hour)), 1) }),
		"issued long ago":      doc(func(s string) string { return strings.Replace(s, stampOf(now), stampOf(now.Add(-time.Hour)), 1) }),
		"no issuer":            doc(func(s string) string { return strings.Replace(s, `<saml:Issuer>`+app+`</saml:Issuer>`, ``, 1) }),
		"two issuers":          doc(func(s string) string { return strings.Replace(s, `</saml:Issuer>`, `</saml:Issuer><saml:Issuer>other</saml:Issuer>`, 1) }),
		"redirect binding":     doc(func(s string) string { return strings.Replace(s, `HTTP-POST`, `HTTP-Redirect`, 1) }),
		"acs index":            doc(func(s string) string { return strings.Replace(s, `ProtocolBinding`, `AssertionConsumerServiceIndex="1" ProtocolBinding`, 1) }),
		"bad boolean":          doc(func(s string) string { return strings.Replace(s, `ProtocolBinding`, `ForceAuthn="yes" ProtocolBinding`, 1) }),
		"wrong root":           redirectOf(t, `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_a" Version="2.0"/>`, ""),
	}
	for name, q := range cases {
		if _, err := saml.ParseSSORequest(q, now, saml.DefaultSkew); !errors.Is(err, saml.ErrBadRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func stampOf(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func TestVerifyRedirectSignature(t *testing.T) {
	i := samltest.New(t, "x")
	key := i.Key.(*rsa.PrivateKey)
	const dest = "https://id.example.com/t/acme/saml/wiki/sso"
	base := redirect(t, "_a", app, appAC, dest, ident)
	signed := func(alg string) string {
		q := base + "&SigAlg=" + url.QueryEscape(alg)
		sum := sha256.Sum256([]byte(q))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}
	certs := []*x509.Certificate{i.Cert}
	good := signed(saml.SigAlgRSASHA256)
	if r, err := saml.ParseSSORequest(good, now, saml.DefaultSkew); err != nil || !r.Signed {
		t.Fatalf("%+v %v", r, err)
	}
	if err := saml.VerifyRedirectSignature(good, certs); err != nil {
		t.Fatal(err)
	}
	other := samltest.NewKey(t, "y", true)
	for name, q := range map[string]string{
		"changed request":  strings.Replace(good, "SAMLRequest=", "SAMLRequest=A", 1),
		"changed relay":    strings.Replace(good, "state-1", "state-2", 1),
		"relay removed":    strings.Replace(good, "&RelayState=state-1", "", 1),
		"sha-1":            strings.Replace(good, url.QueryEscape(saml.SigAlgRSASHA256), url.QueryEscape("http://www.w3.org/2000/09/xmldsig#rsa-sha1"), 1),
		"no signature":     base,
		"two signatures":   good + "&Signature=AAAA",
		"signature broken": strings.Replace(good, "&Signature=", "&Signature=AA", 1),
	} {
		if err := saml.VerifyRedirectSignature(q, certs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := saml.VerifyRedirectSignature(good, []*x509.Certificate{other.Cert}); err == nil {
		t.Error("another certificate verifies")
	}
	if err := saml.VerifyRedirectSignature(good, []*x509.Certificate{other.Cert, i.Cert}); err != nil {
		t.Errorf("any certificate may verify: %v", err)
	}
}

func FuzzParseSSORequest(f *testing.F) {
	const dest = "https://id.example.com/t/acme/saml/wiki/sso"
	doc, _ := saml.AuthnRequest(saml.Request{ID: "_a", SPEntityID: app, ACSURL: appAC, SSOURL: dest, Now: now})
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	_, _ = w.Write(doc)
	_ = w.Close()
	f.Add("SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(z.Bytes())) + "&RelayState=x")
	f.Add("SAMLRequest=eA%3D%3D")
	f.Add("")
	f.Fuzz(func(t *testing.T, q string) {
		r, err := saml.ParseSSORequest(q, now, saml.DefaultSkew)
		if err == nil && (r.ID == "" || r.Issuer == "" || len(r.RelayState) > saml.MaxRelayState || len(r.ID) > saml.MaxRequestID) {
			t.Fatalf("accepted an incomplete request: %+v", r)
		}
	})
}
