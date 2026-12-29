package saml

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/jonboulle/clockwork"
	saml2 "github.com/russellhaering/gosaml2"
	"github.com/russellhaering/gosaml2/types"
	dsig "github.com/russellhaering/goxmldsig"
)

// The reasons that a response is not accepted. Each is a class: it says which
// rule failed and nothing of the document. They are also the reasons of the
// audit event and the metric of a failed sign-in.
var (
	// ErrSignature: no signature that a stored certificate verifies, over the
	// response or the assertion; or a signature method that is not accepted.
	ErrSignature = errors.New("saml: the signature is missing or not valid")
	// ErrStatus: the identity provider says that the sign-in did not succeed.
	ErrStatus = errors.New("saml: the identity provider did not sign the person in")
	// ErrIssuer: the issuer is not the identity provider of the setting.
	ErrIssuer = errors.New("saml: the issuer is not the identity provider")
	// ErrDestination: the destination or the recipient is not our endpoint.
	ErrDestination = errors.New("saml: the response is not for this endpoint")
	// ErrAudience: the audience restriction does not name our entity id.
	ErrAudience = errors.New("saml: the response is not for this service provider")
	// ErrInResponseTo: the response answers another request than the one that
	// this browser started.
	ErrInResponseTo = errors.New("saml: the response answers another request")
	// ErrExpired: the assertion is not valid now (too early, too late, or it
	// lives longer than MaxLifetime).
	ErrExpired = errors.New("saml: the assertion is not valid at this time")
	// ErrSubject: no usable name identifier.
	ErrSubject = errors.New("saml: the assertion has no usable subject")
)

// The limits of the values that are read from an assertion.
const (
	// DefaultSkew is how far the clocks of the two sides may differ.
	DefaultSkew = 60 * time.Second
	// MaxLifetime is the longest time an assertion may be valid, from
	// NotBefore (or the issue instant) to NotOnOrAfter. Longer ones are
	// refused: the replay record is kept as long as the assertion is valid.
	MaxLifetime = 24 * time.Hour
	// MaxNameID is the longest name identifier, in bytes.
	MaxNameID = 512
	maxID     = 256
	maxValue  = 2048
)

// Settings are what the validation compares a response with. All of it comes
// from the provider that the browser started the flow with, never from the
// response.
type Settings struct {
	// IdPEntityID is the entity id of the identity provider: the issuer that
	// the response and the assertion have to name.
	IdPEntityID string
	// SPEntityID is the entity id of Tugra for this provider: the audience.
	SPEntityID string
	// ACSURL is the address of the assertion consumer service: the destination
	// of the response and the recipient of the assertion.
	ACSURL string
	// Certificates are the signing certificates of the identity provider. More
	// than one is normal during a rollover; any of them verifies.
	Certificates []*x509.Certificate
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Skew is DefaultSkew if zero.
	Skew time.Duration
}

func (s Settings) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s Settings) skew() time.Duration {
	if s.Skew > 0 {
		return s.Skew
	}
	return DefaultSkew
}

// Assertion is what a verified response says about the person. Everything in
// it was covered by a signature of a certificate of the provider.
type Assertion struct {
	// ID is the id of the assertion: the key of the replay record.
	ID string
	// NameID and NameIDFormat are the name identifier of the subject.
	NameID, NameIDFormat string
	// Attributes are the attribute values by Name.
	Attributes map[string][]string
	// ExpiresAt is the time to keep the replay record until: the end of the
	// validity of the assertion and of the skew.
	ExpiresAt time.Time
	// SessionIndex and AuthnInstant are of the authentication statement, if any.
	SessionIndex string
	AuthnInstant time.Time
}

// Attribute returns the first non-empty value of the attribute with this
// name, trimmed.
func (a Assertion) Attribute(name string) (string, bool) {
	for _, v := range a.Attributes[name] {
		if v = clean(v); v != "" {
			return v, true
		}
	}
	return "", false
}

// Validate checks the response that the browser posted (the SAMLResponse of the
// HTTP-POST binding, base64) against the settings and the id of the request
// that this browser sent, and returns what it says. The request id is the one
// that the flow stored when it built the request: a response that answers
// another request is refused, and so is a response without InResponseTo
// (IdP-initiated sign-in is not supported).
func Validate(set Settings, encoded, requestID string) (Assertion, error) {
	if requestID == "" || set.IdPEntityID == "" || set.SPEntityID == "" || set.ACSURL == "" || len(set.Certificates) == 0 {
		return Assertion{}, ErrStructure
	}
	// A certificate with a weak key verifies nothing.
	roots := StrongCertificates(set.Certificates)
	if len(roots) == 0 {
		return Assertion{}, ErrWeakKey
	}
	if len(encoded) == 0 || len(encoded) > MaxResponse {
		return Assertion{}, ErrMalformed
	}
	// The browser's base64 may have line breaks. Nothing else is cleaned.
	encoded = strings.NewReplacer("\r", "", "\n", "", " ", "", "\t", "").Replace(encoded)
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Assertion{}, ErrMalformed
	}
	// The POST binding is the XML itself. The library would also inflate a
	// compressed one; that is the redirect binding, which a response never uses.
	if len(raw) == 0 || raw[0] != '<' {
		return Assertion{}, ErrMalformed
	}
	sh, err := scan(raw, MaxResponse, true)
	if err != nil {
		return Assertion{}, err
	}
	if sh.root != "Response" || sh.responses != 1 || sh.assertions != 1 || sh.signatures > 2 {
		return Assertion{}, ErrStructure
	}
	if sh.signatures == 0 {
		return Assertion{}, ErrSignature
	}
	now, skew := set.now(), set.skew()
	// The library uses its clock for the validity of the certificate and for
	// the end of the subject confirmation, both without a tolerance. Setting
	// it back by the skew gives them the same tolerance as the checks below.
	sp := &saml2.SAMLServiceProvider{
		IdentityProviderIssuer:      set.IdPEntityID,
		AssertionConsumerServiceURL: set.ACSURL,
		AudienceURI:                 set.SPEntityID,
		IDPCertificateStore:         &dsig.MemoryX509CertificateStore{Roots: roots},
		Clock:                       dsig.NewFakeClock(clockwork.NewFakeClockAt(now.Add(-skew))),
		MaximumDecompressedBodySize: MaxResponse,
		MaximumXMLTokens:            maxElements * 3,
	}
	resp, err := sp.ValidateEncodedResponse(encoded)
	if err != nil {
		return Assertion{}, classify(err)
	}
	return check(set, resp, requestID, now, skew)
}

// classify maps an error of the library to a class. Everything the library
// refuses after it parsed the document is a failed signature, a wrong issuer,
// destination, recipient or status, or an expired confirmation; the text is
// not kept.
func classify(err error) error {
	var invalid saml2.ErrInvalidValue
	if errors.As(err, &invalid) {
		switch invalid.Key {
		case saml2.DestinationAttr, saml2.RecipientAttr:
			return ErrDestination
		case saml2.IssuerTag:
			return ErrIssuer
		case saml2.StatusCodeTag:
			return ErrStatus
		case saml2.NotOnOrAfterAttr:
			return ErrExpired
		}
		return ErrStructure
	}
	var missing saml2.ErrMissingElement
	if errors.As(err, &missing) {
		return ErrStructure
	}
	return ErrSignature
}

// check applies the rules to a response whose signature the library verified.
// resp holds only signed content.
func check(set Settings, resp *types.Response, requestID string, now time.Time, skew time.Duration) (Assertion, error) {
	if len(resp.Assertions) != 1 || len(resp.EncryptedAssertions) != 0 {
		return Assertion{}, ErrStructure
	}
	a := resp.Assertions[0]
	if !resp.SignatureValidated && !a.SignatureValidated {
		return Assertion{}, ErrSignature
	}
	// The library accepts a response without a destination. A response that
	// has none could be carried to any endpoint, so it is refused.
	if resp.Destination != set.ACSURL {
		return Assertion{}, ErrDestination
	}
	if resp.Issuer == nil || clean(resp.Issuer.Value) != set.IdPEntityID || a.Issuer == nil || clean(a.Issuer.Value) != set.IdPEntityID {
		return Assertion{}, ErrIssuer
	}
	if resp.Status == nil || resp.Status.StatusCode == nil || resp.Status.StatusCode.Value != saml2.StatusCodeSuccess {
		return Assertion{}, ErrStatus
	}
	if resp.InResponseTo != requestID {
		return Assertion{}, ErrInResponseTo
	}
	if resp.IssueInstant.After(now.Add(skew)) {
		return Assertion{}, ErrExpired
	}
	if a.ID == "" || len(a.ID) > maxID || a.Version != "2.0" {
		return Assertion{}, ErrStructure
	}
	if a.Subject == nil || a.Subject.SubjectConfirmation == nil || a.Subject.SubjectConfirmation.Method != saml2.SubjMethodBearer {
		return Assertion{}, ErrStructure
	}
	data := a.Subject.SubjectConfirmation.SubjectConfirmationData
	if data == nil || data.Recipient != set.ACSURL {
		return Assertion{}, ErrDestination
	}
	if data.InResponseTo != requestID {
		return Assertion{}, ErrInResponseTo
	}
	confirmEnd, err := time.Parse(time.RFC3339, data.NotOnOrAfter)
	if err != nil || !now.Add(-skew).Before(confirmEnd) {
		return Assertion{}, ErrExpired
	}
	end, err := conditions(a.Conditions, set.SPEntityID, a.IssueInstant, now, skew)
	if err != nil {
		return Assertion{}, err
	}
	if confirmEnd.Before(end) {
		end = confirmEnd
	}
	out := Assertion{ID: a.ID, ExpiresAt: end.Add(skew), Attributes: map[string][]string{}}
	if err := subject(&out, a.Subject.NameID); err != nil {
		return Assertion{}, err
	}
	if a.AttributeStatement != nil {
		for _, at := range a.AttributeStatement.Attributes {
			for _, v := range at.Values {
				if len(v.Value) <= maxValue && v.NameID == nil {
					out.Attributes[at.Name] = append(out.Attributes[at.Name], v.Value)
				}
			}
		}
	}
	if st := a.AuthnStatement; st != nil {
		out.SessionIndex = st.SessionIndex
		if st.AuthnInstant != nil {
			out.AuthnInstant = *st.AuthnInstant
		}
	}
	return out, nil
}

// conditions checks the validity window and the audience, and returns the end
// of the window. The window is required and is at most MaxLifetime long.
func conditions(c *types.Conditions, audience string, issued, now time.Time, skew time.Duration) (time.Time, error) {
	if c == nil || len(c.AudienceRestrictions) == 0 {
		return time.Time{}, ErrAudience
	}
	end, err := time.Parse(time.RFC3339, c.NotOnOrAfter)
	if err != nil {
		return time.Time{}, ErrExpired
	}
	start := issued
	if c.NotBefore != "" {
		if start, err = time.Parse(time.RFC3339, c.NotBefore); err != nil {
			return time.Time{}, ErrExpired
		}
		if now.Add(skew).Before(start) {
			return time.Time{}, ErrExpired
		}
	}
	if !now.Add(-skew).Before(end) || end.Sub(start) > MaxLifetime {
		return time.Time{}, ErrExpired
	}
	// Every restriction has to name us: they are ANDed.
	for _, r := range c.AudienceRestrictions {
		found := false
		for _, a := range r.Audiences {
			if clean(a.Value) == audience {
				found = true
			}
		}
		if !found {
			return time.Time{}, ErrAudience
		}
	}
	return end, nil
}

// subject reads the name identifier. It is compared and stored as it is, after
// the space around it is trimmed; no case folding.
func subject(out *Assertion, n *types.NameID) error {
	if n == nil {
		return ErrSubject
	}
	v := clean(n.Value)
	if v == "" || len(v) > MaxNameID || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return ErrSubject
	}
	out.NameID, out.NameIDFormat = v, n.Format
	return nil
}
