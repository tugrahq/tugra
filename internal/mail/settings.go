// Package mail holds the SMTP settings and sends messages with them. The
// settings of the tenant "system" serve every tenant that has none of its own.
package mail

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/directory"
)

// How a connection is protected. There is no way without TLS.
const (
	STARTTLS    = "starttls"
	ImplicitTLS = "tls"
)

const (
	maxAddress  = 254
	maxHost     = 253
	maxUsername = 256
	maxPassword = 1024
	maxFromName = 100 // characters
	maxDomains  = 100
)

// Settings are an SMTP server and the sender of the messages.
type Settings struct {
	Host string
	// Port is 587, or 465 for implicit TLS, if zero.
	Port int
	// Security is STARTTLS if empty, or ImplicitTLS if the port is 465.
	Security           string
	Username, Password string
	From, FromName     string
	// AllowedSenderDomains limits the From address that tenant administrators
	// may set. Only the settings of the system have it.
	AllowedSenderDomains []string
}

// Normalized fills in the defaults and writes the domains in one way.
func (s Settings) Normalized() Settings {
	if s.Security == "" {
		s.Security = STARTTLS
		if s.Port == 465 {
			s.Security = ImplicitTLS
		}
	}
	if s.Port == 0 {
		s.Port = 587
		if s.Security == ImplicitTLS {
			s.Port = 465
		}
	}
	domains := make([]string, len(s.AllowedSenderDomains))
	for i, d := range s.AllowedSenderDomains {
		domains[i] = strings.ToLower(d)
	}
	slices.Sort(domains)
	s.AllowedSenderDomains = slices.Compact(domains)
	return s
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, args...))
}

// Validate checks normalized settings of a tenant. It does not check that the
// password belongs to the username, which depends on what is stored. No error
// repeats a value.
func (s Settings) Validate(tenant string) error {
	switch {
	case !validHost(s.Host):
		return invalid("host is a host name or an IP address, without a port")
	case s.Port < 1 || s.Port > 65535:
		return invalid("port is a number from 1 to 65535")
	case s.Security != STARTTLS && s.Security != ImplicitTLS:
		return invalid("security is starttls or tls")
	case !plain(s.Username, maxUsername):
		return invalid("username is at most %d characters without control characters", maxUsername)
	case !plain(s.Password, maxPassword):
		return invalid("password is at most %d characters without control characters", maxPassword)
	case !ValidAddress(s.From):
		return invalid("from is an email address such as no-reply@example.com")
	case !plain(s.FromName, maxFromName):
		return invalid("from_name is at most %d characters without control characters", maxFromName)
	case tenant != directory.SystemTenant && len(s.AllowedSenderDomains) > 0:
		return invalid("allowed_sender_domains is a setting of the system only")
	case len(s.AllowedSenderDomains) > maxDomains:
		return invalid("allowed_sender_domains lists at most %d domains", maxDomains)
	}
	for _, d := range s.AllowedSenderDomains {
		if len(d) > maxHost || !hostName.MatchString(d) {
			return invalid("allowed_sender_domains lists domain names")
		}
	}
	return nil
}

func plain(s string, max int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

// The forms of a host name and of an address, which the API description shows
// (ECMA 262 and RE2 read them the same way).
const (
	HostNamePattern = `^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$`
	AddressPattern  = "^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)

// Limits of the values, for the API description.
const (
	MaxAddress  = maxAddress
	MaxHost     = maxHost
	MaxUsername = maxUsername
	MaxPassword = maxPassword
	MaxFromName = maxFromName
	MaxDomains  = maxDomains
)

var (
	hostName = regexp.MustCompile(HostNamePattern)
	address  = regexp.MustCompile(AddressPattern)
)

// ValidAddress says whether s is a bare email address in ASCII. Anything that
// could add a header or a second recipient is not.
func ValidAddress(s string) bool { return len(s) <= maxAddress && address.MatchString(s) }

func validHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	name := strings.TrimSuffix(h, ".")
	return len(name) <= maxHost && hostName.MatchString(name)
}

// domain returns the part of a valid address after the @, in lower case.
func domain(addr string) string {
	_, d, _ := strings.Cut(addr, "@")
	return strings.ToLower(d)
}

// internalHost says whether the setting itself names an address that is not
// public. A name that resolves to one is refused when a message is sent.
func internalHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return !Public(a)
	}
	name := strings.ToLower(strings.TrimSuffix(h, "."))
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

var (
	// reserved4 are ranges of IPv4 that are not the public internet, besides
	// what netip knows as private, loopback, link local and multicast.
	reserved4 = prefixes("0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", // NOSONAR: a range that is refused, not an address to connect to
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4") // NOSONAR: a range that is refused, not an address to connect to
	// Only global unicast of IPv6 is public, without the ranges that are for
	// protocols and documentation or carry an IPv4 address.
	global6   = netip.MustParsePrefix("2000::/3")                                // NOSONAR: a range that is refused, not an address to connect to
	reserved6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20") // NOSONAR: a range that is refused, not an address to connect to
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Public says whether a is an address of the public internet.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	if a.Is4() {
		return !slices.ContainsFunc(reserved4, in)
	}
	return global6.Contains(a) && !slices.ContainsFunc(reserved6, in)
}
