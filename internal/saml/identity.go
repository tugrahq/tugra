package saml

import (
	"net/mail"
	"strings"
	"unicode/utf8"
)

// The name identifier formats that the rules look at.
const (
	// FormatEmail is the format of a name identifier that is an address.
	FormatEmail = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	// FormatTransient is a name that changes with every sign-in: no subject.
	FormatTransient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
)

// maxAddress is the longest address that is read (RFC 5321).
const maxAddress = 254

// MaxSubject is the longest subject that is kept, in bytes: the size of the
// column of the identities.
const MaxSubject = 255

// The names of the attributes that carry the address and the display name,
// when the administrator names none: what ADFS, Entra ID, Okta, Shibboleth and
// the LDAP schema use.
var (
	emailAttributes = []string{
		"email", "mail", "emailaddress", "Email", "EmailAddress",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		"http://schemas.xmlsoap.org/claims/EmailAddress",
		"urn:oid:0.9.2342.19200300.100.1.3",
	}
	nameAttributes = []string{
		"displayName", "name", "cn", "Name",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
		"http://schemas.microsoft.com/identity/claims/displayname",
		"urn:oid:2.16.840.1.113730.3.1.241",
		"urn:oid:2.5.4.3",
	}
)

// AttributeNames name the attributes to read. An empty name is the default.
type AttributeNames struct{ Email, Name, Subject string }

// Identity is the person that an assertion names.
type Identity struct {
	// Subject is stable for the person at the provider: the name identifier, or
	// the attribute that the administrator chose.
	Subject string
	// Email is an address in the form of a plain address, as the assertion has
	// it (the caller normalizes it); empty if there is none that can be used.
	Email string
	// Name is the display name as the assertion has it; empty if there is none.
	Name string
}

// Identity reads the subject, the address and the name from the assertion. The
// subject is required and may not be a name of the format transient, which is
// another one at the next sign-in. The address and the name are optional.
func (a Assertion) Identity(n AttributeNames) (Identity, error) {
	var out Identity
	if n.Subject != "" {
		v, ok := a.Attribute(n.Subject)
		if !ok || !printable(v) {
			return out, ErrSubject
		}
		out.Subject = v
	} else {
		if a.NameIDFormat == FormatTransient || !printable(a.NameID) {
			return out, ErrSubject
		}
		out.Subject = a.NameID
	}
	if len(out.Subject) > MaxSubject || !utf8.ValidString(out.Subject) {
		return out, ErrSubject
	}
	switch {
	case n.Email != "":
		out.Email = address(a.first(n.Email))
	case a.NameIDFormat == FormatEmail:
		out.Email = address(a.NameID)
	default:
		out.Email = address(a.first(emailAttributes...))
	}
	if n.Name != "" {
		out.Name = a.first(n.Name)
	} else {
		out.Name = a.first(nameAttributes...)
	}
	return out, nil
}

func (a Assertion) first(names ...string) string {
	for _, name := range names {
		if v, ok := a.Attribute(name); ok {
			return v
		}
	}
	return ""
}

// address returns v if it is a plain address, and "" for anything else, such as
// "Ada <ada@example.com>" or a value with two addresses.
func address(v string) string {
	if v == "" || len(v) > maxAddress || !utf8.ValidString(v) {
		return ""
	}
	parsed, err := mail.ParseAddress(v)
	if err != nil || parsed.Address != v || parsed.Name != "" {
		return ""
	}
	return v
}

// printable says that a subject has no control character and no space at the
// ends; it is at most MaxNameID bytes.
func printable(v string) bool {
	return v != "" && len(v) <= MaxNameID && v == strings.TrimSpace(v) &&
		!strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f })
}
