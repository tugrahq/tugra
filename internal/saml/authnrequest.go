package saml

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of the request that an application sends to Tugra.
const (
	// MaxRequestQuery is the longest query string that is read, MaxRequestXML
	// the longest request after it is inflated, MaxRelayState the longest relay
	// state (SAML Bindings 3.4.3: at most 80 bytes), MaxRequestID the longest id.
	MaxRequestQuery = 16 << 10
	MaxRequestXML   = 64 << 10
	MaxRelayState   = 80
	MaxRequestID    = 128
	maxIssuer       = 1024
	maxACS          = 2048
)

// SigAlgRSASHA256 is the only signature algorithm of a signed redirect request.
const SigAlgRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"

// Context class that Tugra can promise.
const (
	ClassPasswordProtectedTransport = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
	// StatusNoPassive, StatusSuccess and the others are the status codes of a response.
	StatusSuccess             = "urn:oasis:names:tc:SAML:2.0:status:Success"
	StatusRequester           = "urn:oasis:names:tc:SAML:2.0:status:Requester"
	StatusResponder           = "urn:oasis:names:tc:SAML:2.0:status:Responder"
	StatusNoPassive           = "urn:oasis:names:tc:SAML:2.0:status:NoPassive"
	StatusNoAuthnContext      = "urn:oasis:names:tc:SAML:2.0:status:NoAuthnContext"
	StatusInvalidNameIDPolicy = "urn:oasis:names:tc:SAML:2.0:status:InvalidNameIDPolicy"
	StatusRequestDenied       = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"
	StatusAuthnFailed         = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"
	statusMinimumComparison   = "minimum"
	statusMaximumComparison   = "maximum"
	nsXMLSchema               = "http://www.w3.org/2001/XMLSchema"
	nsXMLSchemaInstance       = "http://www.w3.org/2001/XMLSchema-instance"
	attrNameFormatBasic       = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
	attrNameFormatURI         = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	subjectConfirmationBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	nsAssertionVersion        = "2.0"
)

// ErrBadRequest means that the request of the application cannot be used.
// The text names a class and never a value of the request.
var ErrBadRequest = errors.New("saml: the request is not valid")

// ncName is the id of a request: an XML name without colon, ASCII only.
var ncName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// SSORequest is what Tugra reads of an authentication request. Fields of the
// XML that Tugra does not act on are not read.
type SSORequest struct {
	ID          string
	Issuer      string
	Destination string
	// ACSURL is the AssertionConsumerServiceURL of the request, empty if it has none.
	ACSURL       string
	IssueInstant time.Time
	ForceAuthn   bool
	IsPassive    bool
	// NameIDFormat is the format that the request asks for, empty for none.
	NameIDFormat string
	AllowCreate  bool
	// AuthnContextOK is false when the request asks for a context that Tugra
	// cannot give (it only has PasswordProtectedTransport).
	AuthnContextOK bool
	RelayState     string
	// Signed says that the query has a Signature and a SigAlg. It is not
	// verified: VerifyRedirectSignature does that.
	Signed bool
}

type authnRequestXML struct {
	XMLName         xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
	ID              string   `xml:"ID,attr"`
	Version         string   `xml:"Version,attr"`
	IssueInstant    string   `xml:"IssueInstant,attr"`
	Destination     string   `xml:"Destination,attr"`
	ACSURL          string   `xml:"AssertionConsumerServiceURL,attr"`
	ACSIndex        string   `xml:"AssertionConsumerServiceIndex,attr"`
	ProtocolBinding string   `xml:"ProtocolBinding,attr"`
	ForceAuthn      string   `xml:"ForceAuthn,attr"`
	IsPassive       string   `xml:"IsPassive,attr"`
	Issuer          []struct {
		Value  string `xml:",chardata"`
		Format string `xml:"Format,attr"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	NameIDPolicy []struct {
		Format      string `xml:"Format,attr"`
		AllowCreate string `xml:"AllowCreate,attr"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol NameIDPolicy"`
	RequestedAuthnContext []struct {
		Comparison string   `xml:"Comparison,attr"`
		Classes    []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextClassRef"`
	} `xml:"urn:oasis:names:tc:SAML:2.0:protocol RequestedAuthnContext"`
}

// ParseSSORequest reads the request of the HTTP-Redirect binding from the raw
// query string of the single sign-on address. now and skew decide whether
// IssueInstant is near enough. Nothing in the request is believed yet: the
// caller checks the issuer against the application of the path, the destination
// against its own address, and the address of the response against the
// registered ones.
func ParseSSORequest(rawQuery string, now time.Time, skew time.Duration) (SSORequest, error) {
	var out SSORequest
	if len(rawQuery) == 0 || len(rawQuery) > MaxRequestQuery {
		return out, ErrBadRequest
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return out, ErrBadRequest
	}
	one := func(name string, required bool) (string, error) {
		v := q[name]
		if len(v) > 1 || (required && len(v) == 0) {
			return "", ErrBadRequest
		}
		if len(v) == 0 {
			return "", nil
		}
		return v[0], nil
	}
	reqText, err := one("SAMLRequest", true)
	if err != nil {
		return out, err
	}
	if out.RelayState, err = one("RelayState", false); err != nil {
		return out, err
	}
	sigAlg, err := one("SigAlg", false)
	if err != nil {
		return out, err
	}
	sig, err := one("Signature", false)
	if err != nil {
		return out, err
	}
	// A relay state is echoed to the application, so it is plain text of a
	// small size. It is never logged.
	if len(out.RelayState) > MaxRelayState || !printableText(out.RelayState) {
		return out, ErrBadRequest
	}
	out.Signed = sig != "" && sigAlg != ""
	if (sig == "") != (sigAlg == "") {
		return out, ErrBadRequest
	}
	raw, err := base64.StdEncoding.DecodeString(reqText)
	if err != nil || len(raw) == 0 {
		return out, ErrBadRequest
	}
	doc, err := inflate(raw, MaxRequestXML)
	if err != nil {
		return out, ErrBadRequest
	}
	if _, err := scan(doc, MaxRequestXML, false); err != nil {
		return out, ErrBadRequest
	}
	var x authnRequestXML
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict, d.Entity = true, nil
	if err := d.Decode(&x); err != nil {
		return out, ErrBadRequest
	}
	return out, finish(&out, x, now, skew)
}

func finish(out *SSORequest, x authnRequestXML, now time.Time, skew time.Duration) error {
	if x.Version != nsAssertionVersion || len(x.ID) > MaxRequestID || !ncName.MatchString(x.ID) {
		return ErrBadRequest
	}
	when, err := time.Parse(time.RFC3339, x.IssueInstant)
	if err != nil || when.After(now.Add(skew)) || when.Before(now.Add(-skew)) {
		return ErrBadRequest
	}
	if len(x.Issuer) != 1 || len(x.NameIDPolicy) > 1 || len(x.RequestedAuthnContext) > 1 {
		return ErrBadRequest
	}
	issuer := strings.TrimSpace(x.Issuer[0].Value)
	if issuer == "" || len(issuer) > maxIssuer || !printableText(issuer) {
		return ErrBadRequest
	}
	// The response goes by POST, to an address and not an index; neither is
	// believed before it has been compared with the registered ones.
	if x.ACSIndex != "" || (x.ProtocolBinding != "" && x.ProtocolBinding != BindingPost) {
		return ErrBadRequest
	}
	if len(x.ACSURL) > maxACS || len(x.Destination) > maxACS || !printableText(x.ACSURL) || !printableText(x.Destination) {
		return ErrBadRequest
	}
	for _, f := range []struct {
		v    string
		into *bool
	}{{x.ForceAuthn, &out.ForceAuthn}, {x.IsPassive, &out.IsPassive}} {
		switch f.v {
		case "", "false", "0":
		case "true", "1":
			*f.into = true
		default:
			return ErrBadRequest
		}
	}
	out.ID, out.Issuer, out.Destination, out.ACSURL, out.IssueInstant = x.ID, issuer, x.Destination, x.ACSURL, when
	if len(x.NameIDPolicy) == 1 {
		p := x.NameIDPolicy[0]
		out.NameIDFormat = p.Format
		out.AllowCreate = p.AllowCreate == "true" || p.AllowCreate == "1"
	}
	out.AuthnContextOK = true
	if len(x.RequestedAuthnContext) == 1 && len(x.RequestedAuthnContext[0].Classes) > 0 {
		c := x.RequestedAuthnContext[0]
		has := false
		for _, class := range c.Classes {
			has = has || strings.TrimSpace(class) == ClassPasswordProtectedTransport
		}
		// minimum and maximum are about an order of contexts that Tugra does
		// not rank, so only the exact and better comparisons can fail.
		out.AuthnContextOK = has || c.Comparison == statusMinimumComparison || c.Comparison == statusMaximumComparison
	}
	return nil
}

// printableText is true for text without control characters and valid UTF-8.
func printableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// inflate reads a raw DEFLATE stream and refuses one that is larger than limit
// after it is inflated, so that a small request cannot take much memory.
func inflate(raw []byte, limit int) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(raw))
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil || len(out) > limit {
		return nil, ErrBadRequest
	}
	return out, nil
}

// VerifyRedirectSignature checks the signature of a request of the HTTP-Redirect
// binding (SAML Bindings 3.4.4.1): over the query string as it was sent, in the
// order SAMLRequest, RelayState, SigAlg, with the encoding that the sender
// used. Only RSA with SHA-256 is accepted. The signature is good if any of the
// certificates verifies it.
func VerifyRedirectSignature(rawQuery string, certs []*x509.Certificate) error {
	parts := map[string]string{}
	for _, kv := range strings.Split(rawQuery, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, dup := parts[k]; dup {
			return ErrBadRequest
		}
		parts[k] = v
	}
	rawReq, rawAlg, rawSig := parts["SAMLRequest"], parts["SigAlg"], parts["Signature"]
	if rawReq == "" || rawAlg == "" || rawSig == "" {
		return ErrBadRequest
	}
	alg, err := url.QueryUnescape(rawAlg)
	if err != nil || alg != SigAlgRSASHA256 {
		return ErrBadRequest
	}
	sigText, err := url.QueryUnescape(rawSig)
	if err != nil {
		return ErrBadRequest
	}
	sig, err := base64.StdEncoding.DecodeString(sigText)
	if err != nil {
		return ErrBadRequest
	}
	signed := "SAMLRequest=" + rawReq
	if rs, ok := parts["RelayState"]; ok {
		signed += "&RelayState=" + rs
	}
	signed += "&SigAlg=" + rawAlg
	sum := sha256.Sum256([]byte(signed))
	for _, c := range StrongCertificates(certs) {
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil { // NOSONAR: PKCS#1 v1.5 with SHA-256 is the only signature that the SAML redirect binding defines; this verifies, nothing is encrypted
			return nil
		}
	}
	return ErrBadRequest
}
