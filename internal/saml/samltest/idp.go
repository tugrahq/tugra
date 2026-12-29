// Package samltest is an identity provider for tests: it makes a key and a
// certificate, and builds signed SAML responses with the faults that the
// validation has to catch. It signs with the same library that the service
// provider verifies with, so that a test response is a real one.
package samltest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// Namespaces and values that tests use.
const (
	NSAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	NSProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	NSDSig      = "http://www.w3.org/2000/09/xmldsig#"
	FormatEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	FormatTrans = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
	SigSHA1     = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
)

// IdP is an identity provider with one key.
type IdP struct {
	EntityID string
	SSOURL   string
	Key      crypto.Signer
	Cert     *x509.Certificate
}

var (
	rsaOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func sharedRSA(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	rsaOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return rsaKey
}

// New makes an identity provider with an RSA key. Only the first call of a test
// binary pays for the key: every provider of a binary shares it, so use
// NewKey where two providers must have different keys.
func New(tb testing.TB, entityID string) *IdP {
	tb.Helper()
	return fromKey(tb, entityID, sharedRSA(tb), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
}

// NewKey makes an identity provider with its own key: ECDSA P-256 if ec, else RSA.
func NewKey(tb testing.TB, entityID string, ec bool) *IdP {
	tb.Helper()
	var key crypto.Signer
	var err error
	if ec {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		tb.Fatal(err)
	}
	return fromKey(tb, entityID, key, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
}

// NewWeak makes a provider whose RSA key is too short to be trusted.
func NewWeak(tb testing.TB, entityID string) *IdP {
	tb.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		tb.Fatal(err)
	}
	return fromKey(tb, entityID, key, time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC))
}

// NewExpired makes a provider whose certificate has ended.
func NewExpired(tb testing.TB, entityID string) *IdP {
	tb.Helper()
	return fromKey(tb, entityID, sharedRSA(tb), time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC))
}

func fromKey(tb testing.TB, entityID string, key crypto.Signer, from, to time.Time) *IdP {
	tb.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "test idp"},
		NotBefore: from, NotAfter: to, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		tb.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return &IdP{EntityID: entityID, SSOURL: "https://idp.example/sso", Key: key, Cert: cert}
}

// Options say what a response contains. The zero value of a field means the
// ordinary value; the Omit and Override fields make the faults.
type Options struct {
	// Now is the time of the response; the validity of the assertion is
	// counted from it.
	Now time.Time
	// AuthnInstant is when the person signed in at the provider, Now if zero.
	AuthnInstant time.Time
	// ACS is the destination and the recipient. Audience is the entity id of
	// the service provider. InResponseTo is the id of the request.
	ACS, Audience, InResponseTo string
	// NameID, Format and Attributes are the subject.
	NameID, Format string
	Attributes     map[string][]string
	// ResponseID and AssertionID default to fresh values.
	ResponseID, AssertionID string
	// Issuer is the issuer of the response and the assertion, EntityID if empty.
	Issuer string
	// Status is the status code, success if empty.
	Status string
	// SignResponse and SignAssertion say what is signed. If neither is set the
	// assertion is signed, which is what most providers do.
	SignResponse, SignAssertion, Unsigned bool
	// Before and After are the validity of the assertion around Now (a minute
	// and five minutes if zero).
	Before, After time.Duration
	// Destination and Recipient replace ACS where they are set. OmitDestination
	// leaves the attribute out.
	Destination, Recipient string
	OmitDestination        bool
	// OmitInResponseTo leaves out the attribute of the response and of the
	// subject confirmation. OmitAudience leaves out the restriction.
	OmitInResponseTo, OmitAudience bool
	// Method is the signature method (the library's default is SHA-256).
	Method string
}

func (o Options) defaults(i *IdP) Options {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.AuthnInstant.IsZero() {
		o.AuthnInstant = o.Now
	}
	if o.Issuer == "" {
		o.Issuer = i.EntityID
	}
	if o.Status == "" {
		o.Status = "urn:oasis:names:tc:SAML:2.0:status:Success"
	}
	if o.Before == 0 {
		o.Before = time.Minute
	}
	if o.After == 0 {
		o.After = 5 * time.Minute
	}
	if o.NameID == "" {
		o.NameID = "ada@example.com"
	}
	if o.Format == "" {
		o.Format = FormatEmail
	}
	if o.ResponseID == "" {
		o.ResponseID = "_r" + random()
	}
	if o.AssertionID == "" {
		o.AssertionID = "_a" + random()
	}
	if o.Destination == "" {
		o.Destination = o.ACS
	}
	if o.Recipient == "" {
		o.Recipient = o.ACS
	}
	return o
}

func random() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func esc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// AssertionXML is the assertion, not signed.
func (i *IdP) AssertionXML(o Options) string {
	o = o.defaults(i)
	var attrs bytes.Buffer
	names := make([]string, 0, len(o.Attributes))
	for n := range o.Attributes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&attrs, `<saml:Attribute Name="%s">`, esc(n))
		for _, v := range o.Attributes[n] {
			fmt.Fprintf(&attrs, `<saml:AttributeValue>%s</saml:AttributeValue>`, esc(v))
		}
		attrs.WriteString(`</saml:Attribute>`)
	}
	in := ""
	if !o.OmitInResponseTo {
		in = fmt.Sprintf(` InResponseTo="%s"`, esc(o.InResponseTo))
	}
	aud := ""
	if !o.OmitAudience {
		aud = fmt.Sprintf(`<saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>`, esc(o.Audience))
	}
	return fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s">`+
		`<saml:Issuer>%s</saml:Issuer>`+
		`<saml:Subject><saml:NameID Format="%s">%s</saml:NameID>`+
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData%s NotOnOrAfter="%s" Recipient="%s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">%s</saml:Conditions>`+
		`<saml:AuthnStatement AuthnInstant="%s" SessionIndex="_s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>`+
		`<saml:AttributeStatement>%s</saml:AttributeStatement></saml:Assertion>`,
		NSAssertion, esc(o.AssertionID), stamp(o.Now), esc(o.Issuer), esc(o.Format), esc(o.NameID),
		in, stamp(o.Now.Add(o.After)), esc(o.Recipient),
		stamp(o.Now.Add(-o.Before)), stamp(o.Now.Add(o.After)), aud, stamp(o.AuthnInstant), attrs.String())
}

// ResponseXML wraps the given assertion XML (possibly empty) in a response, not signed.
func (i *IdP) ResponseXML(o Options, assertion string) string {
	o = o.defaults(i)
	dest := ""
	if !o.OmitDestination {
		dest = fmt.Sprintf(` Destination="%s"`, esc(o.Destination))
	}
	in := ""
	if !o.OmitInResponseTo {
		in = fmt.Sprintf(` InResponseTo="%s"`, esc(o.InResponseTo))
	}
	return fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s"%s%s>`+
		`<saml:Issuer>%s</saml:Issuer><samlp:Status><samlp:StatusCode Value="%s"/></samlp:Status>%s</samlp:Response>`,
		NSProtocol, NSAssertion, esc(o.ResponseID), stamp(o.Now), dest, in, esc(o.Issuer), esc(o.Status), assertion)
}

// Context returns the signing context of the provider.
func (i *IdP) Context(method string) *dsig.SigningContext {
	ctx, err := dsig.NewSigningContext(i.Key, [][]byte{i.Cert.Raw})
	if err != nil {
		panic(err)
	}
	// Exclusive canonicalization, as every provider uses: the signature does
	// not depend on the namespaces of the elements around the signed one.
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if method != "" {
		if err := ctx.SetSignatureMethod(method); err != nil {
			panic(err)
		}
	}
	return ctx
}

// Sign signs the element (enveloped) and puts the signature after its Issuer,
// where SAML has it. It returns the signed element, a copy.
func (i *IdP) Sign(el *etree.Element, method string) *etree.Element {
	sig, err := i.Context(method).ConstructSignature(el, true)
	if err != nil {
		panic(err)
	}
	out := el.Copy()
	idx := 0
	if issuer := out.SelectElement("Issuer"); issuer != nil {
		idx = issuer.Index() + 1
	}
	out.InsertChildAt(idx, sig)
	return out
}

// Parse reads an XML string into a tree.
func Parse(s string) *etree.Element {
	d := etree.NewDocument()
	if err := d.ReadFromString(s); err != nil {
		panic(err)
	}
	return d.Root()
}

// Response builds the response that the options describe, signed as they say.
func (i *IdP) Response(o Options) []byte {
	o = o.defaults(i)
	a := Parse(i.AssertionXML(o))
	signA := o.SignAssertion || (!o.SignResponse && !o.Unsigned)
	if signA && !o.Unsigned {
		a = i.Sign(a, o.Method)
	}
	r := Parse(i.ResponseXML(o, ""))
	r.AddChild(a)
	if o.SignResponse && !o.Unsigned {
		r = i.Sign(r, o.Method)
	}
	return Bytes(r)
}

// Bytes serializes a tree.
func Bytes(el *etree.Element) []byte {
	d := etree.NewDocument()
	d.SetRoot(el.Copy())
	b, err := d.WriteToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// Encode is the SAMLResponse form value of the POST binding.
func Encode(xml []byte) string { return base64.StdEncoding.EncodeToString(xml) }

// MetadataXML is the metadata document of the provider, with the given
// signing certificates besides its own (extra is DER).
func (i *IdP) MetadataXML(extra ...[]byte) string {
	keys := fmt.Sprintf(`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`,
		base64.StdEncoding.EncodeToString(i.Cert.Raw))
	for _, der := range extra {
		keys += fmt.Sprintf(`<md:KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, base64.StdEncoding.EncodeToString(der))
	}
	return fmt.Sprintf(`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="%s" entityID="%s">`+
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">%s`+
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s/post"/>`+
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>`+
		`</md:IDPSSODescriptor></md:EntityDescriptor>`, NSDSig, esc(i.EntityID), keys, esc(i.SSOURL), esc(i.SSOURL))
}
