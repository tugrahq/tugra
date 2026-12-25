package saml

import (
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// What is signed.
const (
	SignAssertion = "assertion"
	SignResponse  = "response"
	SignBoth      = "both"
)

// MaxAttributeValue is the longest value that is released, in bytes.
const MaxAttributeValue = 2048

// ErrBadValue means that a value to be released has a character that XML 1.0
// cannot carry (a control character, a byte sequence that is not UTF-8). It is
// refused and never cleaned: a changed identifier is an identifier of
// somebody else.
var ErrBadValue = errors.New("saml: a value cannot be released in XML")

// ErrCertificate means that the certificate that signs has ended or is not yet
// valid.
var ErrCertificate = errors.New("saml: the signing certificate is not valid now")

// ReleasedAttribute is a released attribute.
type ReleasedAttribute struct {
	Name, FriendlyName string
	// URIFormat is the NameFormat uri; the default is basic.
	URIFormat bool
	Values    []string
}

// IssuedAssertion is everything that an assertion and its response say.
type IssuedAssertion struct {
	// Issuer is the entity id of Tugra, Audience the entity id of the
	// application, ACS the address that the response is posted to (it is the
	// Destination and the Recipient).
	Issuer, Audience, ACS string
	// InResponseTo is the id of the request, empty only for a response that is
	// not an answer.
	InResponseTo string
	// NameID and NameIDFormat are the subject. NameID is released as it is,
	// with every space.
	NameID, NameIDFormat string
	Attributes           []ReleasedAttribute
	// Now is the time of issue. AuthnInstant is when the user signed in.
	// SessionNotOnOrAfter ends the session at the application. SessionIndex
	// names it.
	Now, AuthnInstant, SessionNotOnOrAfter time.Time
	SessionIndex                           string
	// Sign is SignAssertion, SignResponse or SignBoth.
	Sign string
	// Key signs, with Certificate (DER) in the signature.
	Key         crypto.Signer
	Certificate []byte
	// CertNotBefore and CertNotAfter are the dates of the certificate. A
	// response is never signed with one that has ended.
	CertNotBefore, CertNotAfter time.Time
}

// Validity of an assertion, as decided: five minutes, starting a minute before.
const (
	AssertionValidity = 5 * time.Minute
	NotBeforeSkew     = time.Minute
)

// NewID returns an id for an element: 128 random bits behind an underscore,
// because an XML id may not start with a digit.
func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "_" + hex.EncodeToString(b)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// xmlSafe is true for text that XML 1.0 can carry and that has no control
// character: valid UTF-8 (so no lone surrogate), no NUL, and no control
// character other than tab, line feed and carriage return.
func xmlSafe(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return false
		case r == 0xfffe || r == 0xffff:
			return false
		}
	}
	return true
}

func (a IssuedAssertion) check() error {
	values := []string{a.Issuer, a.Audience, a.ACS, a.InResponseTo, a.NameID, a.NameIDFormat, a.SessionIndex}
	if a.Issuer == "" || a.Audience == "" || a.ACS == "" || a.NameID == "" || a.Key == nil || len(a.Certificate) == 0 {
		return errors.New("saml: the assertion needs an issuer, an audience, an address, a subject and a key")
	}
	if a.Sign != SignAssertion && a.Sign != SignResponse && a.Sign != SignBoth {
		return errors.New("saml: unknown signing mode")
	}
	for _, at := range a.Attributes {
		values = append(values, at.Name, at.FriendlyName)
		values = append(values, at.Values...)
		for _, v := range at.Values {
			if len(v) > MaxAttributeValue {
				return ErrBadValue
			}
		}
		if at.Name == "" {
			return ErrBadValue
		}
	}
	if len(a.NameID) > MaxAttributeValue {
		return ErrBadValue
	}
	for _, v := range values {
		if !xmlSafe(v) {
			return ErrBadValue
		}
	}
	if a.Now.Before(a.CertNotBefore) || !a.Now.Before(a.CertNotAfter) {
		return ErrCertificate
	}
	return nil
}

func el(parent *etree.Element, space, tag string) *etree.Element {
	if parent == nil {
		e := etree.NewElement(tag)
		e.Space = space
		return e
	}
	e := parent.CreateElement(tag)
	e.Space = space
	return e
}

// BuildResponse returns the XML of the response with one signed assertion. The
// tree is built element by element, so that no value can add or close one. With
// SignBoth the assertion is signed first and then the response, whose
// signature covers the signed assertion.
func BuildResponse(a IssuedAssertion) (id string, doc []byte, err error) {
	if err := a.check(); err != nil {
		return "", nil, err
	}
	assertion := buildAssertion(a)
	if a.Sign == SignAssertion || a.Sign == SignBoth {
		if assertion, err = sign(assertion, a); err != nil {
			return "", nil, err
		}
	}
	resp := responseShell(a.Now, a.ACS, a.InResponseTo, a.Issuer, StatusSuccess, "")
	resp.AddChild(assertion)
	if a.Sign == SignResponse || a.Sign == SignBoth {
		if resp, err = sign(resp, a); err != nil {
			return "", nil, err
		}
	}
	id = resp.SelectAttrValue("ID", "")
	out, err := serialize(resp)
	return id, out, err
}

// BuildStatusResponse returns an unsigned response that carries a status and no
// assertion, for a request that cannot be answered with one (NoPassive, a
// context that Tugra cannot give, a format that is not registered). It says
// nothing about the user.
func BuildStatusResponse(now time.Time, acs, inResponseTo, issuer, status, message string) ([]byte, error) {
	for _, v := range []string{acs, inResponseTo, issuer, status, message} {
		if !xmlSafe(v) {
			return nil, ErrBadValue
		}
	}
	return serialize(responseShell(now, acs, inResponseTo, issuer, status, message))
}

func responseShell(now time.Time, acs, inResponseTo, issuer, status, message string) *etree.Element {
	r := el(nil, "samlp", "Response")
	r.CreateAttr("xmlns:samlp", nsProtocol)
	r.CreateAttr("xmlns:saml", nsAssertion)
	r.CreateAttr("ID", NewID())
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", stamp(now))
	r.CreateAttr("Destination", acs)
	if inResponseTo != "" {
		r.CreateAttr("InResponseTo", inResponseTo)
	}
	el(r, "saml", "Issuer").SetText(issuer)
	st := el(r, "samlp", "Status")
	el(st, "samlp", "StatusCode").CreateAttr("Value", status)
	if message != "" {
		el(st, "samlp", "StatusMessage").SetText(message)
	}
	return r
}

func buildAssertion(a IssuedAssertion) *etree.Element {
	as := el(nil, "saml", "Assertion")
	as.CreateAttr("xmlns:saml", nsAssertion)
	as.CreateAttr("xmlns:xs", nsXMLSchema)
	as.CreateAttr("xmlns:xsi", nsXMLSchemaInstance)
	as.CreateAttr("ID", NewID())
	as.CreateAttr("Version", "2.0")
	as.CreateAttr("IssueInstant", stamp(a.Now))
	el(as, "saml", "Issuer").SetText(a.Issuer)

	subject := el(as, "saml", "Subject")
	nameID := el(subject, "saml", "NameID")
	if a.NameIDFormat != "" {
		nameID.CreateAttr("Format", a.NameIDFormat)
	}
	nameID.SetText(a.NameID)
	conf := el(subject, "saml", "SubjectConfirmation")
	conf.CreateAttr("Method", subjectConfirmationBearer)
	data := el(conf, "saml", "SubjectConfirmationData")
	if a.InResponseTo != "" {
		data.CreateAttr("InResponseTo", a.InResponseTo)
	}
	data.CreateAttr("NotOnOrAfter", stamp(a.Now.Add(AssertionValidity)))
	data.CreateAttr("Recipient", a.ACS)

	cond := el(as, "saml", "Conditions")
	cond.CreateAttr("NotBefore", stamp(a.Now.Add(-NotBeforeSkew)))
	cond.CreateAttr("NotOnOrAfter", stamp(a.Now.Add(AssertionValidity)))
	el(el(cond, "saml", "AudienceRestriction"), "saml", "Audience").SetText(a.Audience)

	authn := el(as, "saml", "AuthnStatement")
	authn.CreateAttr("AuthnInstant", stamp(a.AuthnInstant))
	if !a.SessionNotOnOrAfter.IsZero() {
		authn.CreateAttr("SessionNotOnOrAfter", stamp(a.SessionNotOnOrAfter))
	}
	if a.SessionIndex != "" {
		authn.CreateAttr("SessionIndex", a.SessionIndex)
	}
	el(el(authn, "saml", "AuthnContext"), "saml", "AuthnContextClassRef").SetText(ClassPasswordProtectedTransport)

	if len(a.Attributes) > 0 {
		stmt := el(as, "saml", "AttributeStatement")
		for _, at := range a.Attributes {
			e := el(stmt, "saml", "Attribute")
			e.CreateAttr("Name", at.Name)
			if at.FriendlyName != "" {
				e.CreateAttr("FriendlyName", at.FriendlyName)
			}
			if at.URIFormat {
				e.CreateAttr("NameFormat", attrNameFormatURI)
			} else {
				e.CreateAttr("NameFormat", attrNameFormatBasic)
			}
			for _, v := range at.Values {
				val := el(e, "saml", "AttributeValue")
				val.CreateAttr("xsi:type", "xs:string")
				val.SetText(v)
			}
		}
	}
	return as
}

// sign signs the element with an enveloped signature and puts it behind the
// Issuer, where SAML has it. Canonicalization is exclusive, as every provider
// uses, so that the signature does not depend on the elements around.
func sign(e *etree.Element, a IssuedAssertion) (*etree.Element, error) {
	ctx, err := dsig.NewSigningContext(a.Key, [][]byte{a.Certificate})
	if err != nil {
		return nil, fmt.Errorf("saml: signing context: %w", err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		return nil, err
	}
	sig, err := ctx.ConstructSignature(e, true)
	if err != nil {
		return nil, fmt.Errorf("saml: sign: %w", err)
	}
	out := e.Copy()
	idx := 0
	if issuer := out.SelectElement("Issuer"); issuer != nil {
		idx = issuer.Index() + 1
	}
	out.InsertChildAt(idx, sig)
	return out, nil
}

// serialize writes the tree. The reference of every signature has to point at
// exactly one element: a document in which an id is not unique is not sent.
func serialize(root *etree.Element) ([]byte, error) {
	ids := map[string]int{}
	var walk func(*etree.Element)
	walk = func(e *etree.Element) {
		if v := e.SelectAttrValue("ID", ""); v != "" {
			ids[v]++
		}
		for _, c := range e.ChildElements() {
			walk(c)
		}
	}
	walk(root)
	for _, ref := range root.FindElements("//Reference") {
		uri := ref.SelectAttrValue("URI", "")
		if len(uri) < 2 || uri[0] != '#' || ids[uri[1:]] != 1 {
			return nil, errors.New("saml: a signature reference does not point at exactly one element")
		}
	}
	d := etree.NewDocument()
	d.SetRoot(root.Copy())
	return d.WriteToBytes()
}

// EncodeResponse is the SAMLResponse form value of the POST binding.
func EncodeResponse(doc []byte) string { return base64.StdEncoding.EncodeToString(doc) }
