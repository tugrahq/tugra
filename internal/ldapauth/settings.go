// Package ldapauth signs people in with an LDAP or Active Directory server: the
// tenant sets up a service account and a search, Tugra finds the entry of the
// person with the service account and then binds as that entry with the
// password that the person typed. The password is never stored. The user is
// created or linked at the first sign-in, as an identity of the provider ldap
// (directory.ProviderLDAP).
//
// Every connection goes through internal/egress, so the server must be a host
// that the installation allows (TUGRA_OUTBOUND_ALLOWED_HOSTS): LDAP servers
// live in private networks, and an administrator of a tenant must not be able
// to point Tugra at one that the operator did not name.
package ldapauth

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idpstore"
)

// The limits of the values. The management API shows them in its description.
const (
	MaxURL      = 512
	MaxDN       = 1024
	MaxFilter   = 1024
	MaxPassword = 1024
	MaxCACert   = 16384
	// MaxAttribute is the longest name of an attribute.
	MaxAttribute = 64
	// AttributePattern is the name of an attribute: letters, digits and
	// hyphens, a letter first (RFC 4512).
	AttributePattern = `^[A-Za-z][A-Za-z0-9-]{0,63}$`
	// MaxLogin is the longest login that is searched for.
	MaxLogin = 320
)

// The defaults and the bounds of the numbers.
const (
	DefaultTimeoutSeconds   = 5
	MaxTimeoutSeconds       = 30
	DefaultMaxConnections   = 5
	MaxMaxConnections       = 20
	DefaultMailAttribute    = "mail"
	DefaultNameAttribute    = "displayName"
	DefaultSubjectAttribute = "entryUUID"
)

// The placeholders of a user filter. Both stand for the login as the person
// typed it, escaped (RFC 4515) so that it can only be a value.
const (
	PlaceholderLogin = "{login}"
	PlaceholderEmail = "{email}"
)

var attribute = regexp.MustCompile(AttributePattern)

// Settings are the settings of the LDAP server of one tenant, with the password
// in clear. It is what a write takes and what the sign-in reads.
type Settings struct {
	// Enabled says that the tenant signs people in with the server.
	Enabled bool
	// URL is ldaps://host[:636], or ldap://host[:389] with StartTLS. Plain
	// ldap:// is only allowed where the installation says so, for tests.
	URL string
	// CACert is the PEM of the certificates that the server certificate must
	// chain to, for the internal authority of a company. Empty means the system
	// roots. TLS is verified either way.
	CACert string
	// BindDN and BindPassword are the service account that searches.
	BindDN, BindPassword string
	// UserBase is the DN where the search starts, UserFilter the filter with
	// {login} (or {email}) in it, GroupFilter an optional second filter that the
	// entry must match too, such as (memberOf=cn=tugra,ou=groups,dc=example,dc=com).
	UserBase, UserFilter, GroupFilter string
	// The attributes that the entry gives: the address, the display name, and
	// the stable identifier that the identity is linked by.
	MailAttribute, NameAttribute, SubjectAttribute string
	// TimeoutSeconds is the time of one sign-in at the server, connect, TLS,
	// search and bind together. MaxConnections is how many of them one instance
	// runs at once for the tenant.
	TimeoutSeconds, MaxConnections int
	// LDAPFirst tries the server first for a person who has a local password
	// too. Without it a person with a local password signs in with it, and the
	// server is for everybody else.
	LDAPFirst bool
	// AllowSignUp lets a person who has no account get one. DefaultRoles are given
	// to the users that this creates. LinkByEmail links the entry to the existing
	// user that has its address, which needs AllowedDomains. AllowedDomains, if
	// any, limit every sign-in to addresses of these domains.
	AllowSignUp    bool
	LinkByEmail    bool
	DefaultRoles   []string
	AllowedDomains []string
}

// Normalized returns s with the defaults filled in and the lists never nil.
func (s Settings) Normalized() Settings {
	s.URL = strings.TrimSpace(s.URL)
	if s.MailAttribute == "" {
		s.MailAttribute = DefaultMailAttribute
	}
	if s.NameAttribute == "" {
		s.NameAttribute = DefaultNameAttribute
	}
	if s.SubjectAttribute == "" {
		s.SubjectAttribute = DefaultSubjectAttribute
	}
	if s.TimeoutSeconds == 0 {
		s.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if s.MaxConnections == 0 {
		s.MaxConnections = DefaultMaxConnections
	}
	if s.DefaultRoles == nil {
		s.DefaultRoles = []string{}
	}
	if s.AllowedDomains == nil {
		s.AllowedDomains = []string{}
	}
	return s
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, args...))
}

// Target is where a URL points: the scheme, the host and the port, with the
// default port of the scheme.
type Target struct {
	Scheme, Host string
	Port         string
}

// Address is host:port.
func (t Target) Address() string { return t.Host + ":" + t.Port }

// ParseURL reads ldaps://host[:port] and ldap://host[:port]. The URL has no
// user info, path, query or fragment: the search base is its own setting.
func ParseURL(raw string) (Target, error) {
	const form = "url is ldaps://host or ldap://host, with an optional port, and nothing after it"
	if raw == "" || len(raw) > MaxURL || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '%' }) {
		return Target{}, invalid("%s", form)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.Opaque != "" || (u.Path != "" && u.Path != "/") || strings.Contains(raw, "#") {
		return Target{}, invalid("%s", form)
	}
	t := Target{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname()), Port: u.Port()}
	if t.Host == "" {
		return Target{}, invalid("%s", form)
	}
	if t.Port == "" {
		t.Port = "389"
		if t.Scheme == "ldaps" {
			t.Port = "636"
		}
	}
	if n := atoi(t.Port); n < 1 || n > 65535 {
		return Target{}, invalid("%s", form)
	}
	return t, nil
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 65535 {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// Validate checks settings that are to be written. A password that is left out
// is not an error here: whether it can stay depends on what is stored. No error
// repeats a secret.
func (s Settings) Validate() error {
	if _, err := ParseURL(s.URL); err != nil {
		return err
	}
	if err := checkCA(s.CACert); err != nil {
		return err
	}
	if err := checkDN("bind_dn", s.BindDN); err != nil {
		return err
	}
	if len(s.BindPassword) > MaxPassword || !utf8.ValidString(s.BindPassword) || strings.ContainsFunc(s.BindPassword, unicode.IsControl) {
		return invalid("bind_password is at most %d bytes without control characters", MaxPassword)
	}
	if err := checkDN("user_base", s.UserBase); err != nil {
		return err
	}
	if err := CheckUserFilter(s.UserFilter); err != nil {
		return err
	}
	if err := CheckGroupFilter(s.GroupFilter); err != nil {
		return err
	}
	for name, v := range map[string]string{"mail_attribute": s.MailAttribute, "name_attribute": s.NameAttribute, "subject_attribute": s.SubjectAttribute} {
		if !attribute.MatchString(v) {
			return invalid("%s is the name of an attribute: letters, digits and hyphens, a letter first, at most %d characters", name, MaxAttribute)
		}
	}
	if s.TimeoutSeconds < 1 || s.TimeoutSeconds > MaxTimeoutSeconds {
		return invalid("timeout_seconds is 1 to %d", MaxTimeoutSeconds)
	}
	if s.MaxConnections < 1 || s.MaxConnections > MaxMaxConnections {
		return invalid("max_connections is 1 to %d", MaxMaxConnections)
	}
	if err := checkPolicy(s); err != nil {
		return err
	}
	return nil
}

// checkDN checks that value is a distinguished name.
func checkDN(field, value string) error {
	if value == "" || len(value) > MaxDN || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
		return invalid("%s is a distinguished name of at most %d bytes", field, MaxDN)
	}
	if _, err := ldap.ParseDN(value); err != nil {
		return invalid("%s is not a distinguished name", field)
	}
	return nil
}

// checkCA checks that the text is PEM with at least one certificate and nothing
// else that is not a certificate.
func checkCA(text string) error {
	if text == "" {
		return nil
	}
	if len(text) > MaxCACert || !utf8.ValidString(text) {
		return invalid("ca_cert is PEM text of at most %d bytes", MaxCACert)
	}
	if _, err := CAPool(text); err != nil {
		return invalid("ca_cert is the PEM of one or more certificates")
	}
	return nil
}

// CAPool returns the pool of the certificates of the PEM text. Every block
// must be a certificate that parses.
func CAPool(text string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest, n := []byte(text), 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("ldapauth: a block of the PEM is not a certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ldapauth: a certificate does not parse")
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, fmt.Errorf("ldapauth: no certificate, or text after the last one")
	}
	return pool, nil
}

// CheckUserFilter checks the filter template: it holds a placeholder, and with
// any value in its place it is a filter that parses.
func CheckUserFilter(f string) error {
	const form = "user_filter is an LDAP filter with {login} or {email} in it, such as (&(objectClass=person)(mail={login})), at most %d bytes"
	if f == "" || len(f) > MaxFilter || !utf8.ValidString(f) || strings.ContainsFunc(f, unicode.IsControl) ||
		(!strings.Contains(f, PlaceholderLogin) && !strings.Contains(f, PlaceholderEmail)) {
		return invalid(form, MaxFilter)
	}
	// The login is a value: every placeholder follows an equals sign, so that it
	// cannot stand where an attribute name or an operator goes.
	for _, ph := range []string{PlaceholderLogin, PlaceholderEmail} {
		for rest := f; ; {
			i := strings.Index(rest, ph)
			if i < 0 {
				break
			}
			if i == 0 || rest[i-1] != '=' {
				return invalid(form, MaxFilter)
			}
			rest = rest[i+len(ph):]
		}
	}
	if _, err := ldap.CompileFilter(UserFilter(f, "user@example.com")); err != nil {
		return invalid(form, MaxFilter)
	}
	return nil
}

// CheckGroupFilter checks the optional second filter.
func CheckGroupFilter(f string) error {
	if f == "" {
		return nil
	}
	if len(f) > MaxFilter || !utf8.ValidString(f) || strings.ContainsFunc(f, unicode.IsControl) ||
		strings.Contains(f, PlaceholderLogin) || strings.Contains(f, PlaceholderEmail) {
		return invalid("group_filter is an LDAP filter without placeholders, such as (memberOf=cn=tugra,ou=groups,dc=example,dc=com), at most %d bytes", MaxFilter)
	}
	if _, err := ldap.CompileFilter(f); err != nil {
		return invalid("group_filter is an LDAP filter, such as (memberOf=cn=tugra,ou=groups,dc=example,dc=com)")
	}
	return nil
}

// UserFilter puts the login into the template. The login is escaped as a
// filter value (RFC 4515): *, (, ), \ and NUL become \xx, so that nothing the
// person types can end the value or add a condition. A placeholder that is in
// the value of the login is not replaced a second time.
func UserFilter(template, login string) string {
	escaped := ldap.EscapeFilter(login)
	var b strings.Builder
	for rest := template; rest != ""; {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			b.WriteString(rest)
			break
		}
		b.WriteString(rest[:i])
		rest = rest[i:]
		switch {
		case strings.HasPrefix(rest, PlaceholderLogin):
			b.WriteString(escaped)
			rest = rest[len(PlaceholderLogin):]
		case strings.HasPrefix(rest, PlaceholderEmail):
			b.WriteString(escaped)
			rest = rest[len(PlaceholderEmail):]
		default:
			b.WriteByte('{')
			rest = rest[1:]
		}
	}
	return b.String()
}

// SearchFilter is what the search sends: the user filter and, if there is one,
// the group filter, both of which the entry must match.
func SearchFilter(userFilter, groupFilter, login string) string {
	f := UserFilter(userFilter, login)
	if groupFilter == "" {
		return f
	}
	return "(&" + f + groupFilter + ")"
}

// checkPolicy checks the roles and the domains, as the identity providers do.
func checkPolicy(s Settings) error {
	if len(s.DefaultRoles) > idpstore.MaxDefaultRoles {
		return invalid("default_roles has at most %d entries", idpstore.MaxDefaultRoles)
	}
	for i, r := range s.DefaultRoles {
		if !roleID.MatchString(r) {
			return invalid("default_roles entries are role ids")
		}
		if slices.Contains(s.DefaultRoles[:i], r) {
			return invalid("default_roles has an entry twice")
		}
	}
	if len(s.AllowedDomains) > idpstore.MaxAllowedDomains {
		return invalid("allowed_domains has at most %d entries", idpstore.MaxAllowedDomains)
	}
	for i, d := range s.AllowedDomains {
		if len(d) > idpstore.MaxDomain || !domain.MatchString(d) {
			return invalid("allowed_domains entries are domains in lower case, such as example.com")
		}
		if slices.Contains(s.AllowedDomains[:i], d) {
			return invalid("allowed_domains has an entry twice")
		}
	}
	if s.LinkByEmail && len(s.AllowedDomains) == 0 {
		return invalid("link_by_email needs allowed_domains")
	}
	return nil
}

var (
	roleID = regexp.MustCompile(directory.RoleIDPattern)
	domain = regexp.MustCompile(idpstore.DomainPattern)
)

// DomainAllowed says whether the address is of one of the allowed domains, or
// whether there is no such limit.
func (s Settings) DomainAllowed(email string) bool {
	if len(s.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	return at > 0 && slices.Contains(s.AllowedDomains, strings.ToLower(email[at+1:]))
}
