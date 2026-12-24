// Package egress is the one place that sends requests to URLs which an
// administrator supplied: back-channel logout, generic OpenID Connect and SAML
// providers, LDAP, the SMS webhook. Such a URL can point at the network behind
// Tugra (a metadata service, a database, an internal admin page), so no other
// package opens its own connection to it.
//
// The dialer resolves the host name once, refuses the connection if any
// resolved address is loopback, private, link-local, shared (CGNAT), multicast,
// unspecified or otherwise not a public unicast address, and then connects to
// the address it checked. Nothing is resolved a second time, so DNS rebinding
// cannot swap the address after the check. Only https and port 443 are allowed
// unless the caller says otherwise, redirects are refused unless the caller
// asks for them for one request, the body and the time are limited, and the
// errors are classes that say nothing about what the target answered.
//
// The installation setting TUGRA_OUTBOUND_ALLOWED_HOSTS relaxes the address
// rule for exactly the entries it lists. It is read from the environment only:
// no API or panel can change it, so a tenant administrator cannot widen it.
package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Class says what went wrong with a request, and nothing more: never the status
// or the body that the target sent, so that a "test connection" button cannot
// be used to look into a network (an SSRF oracle).
type Class string

// The classes of failure. The empty class means no failure.
const (
	// BlockedAddress: the host resolves to an address that is not allowed, or
	// the host name or the port is not allowed.
	BlockedAddress Class = "blocked_address"
	// BlockedScheme: the URL is not https, or has user info or a fragment.
	BlockedScheme Class = "blocked_scheme"
	// TooLarge: the answer is bigger than the limit.
	TooLarge Class = "too_large"
	// Timeout: the request took longer than the total timeout.
	Timeout Class = "timeout"
	// Unreachable: no connection (DNS, refused, TLS) or any other failure.
	Unreachable Class = "unreachable"
	// BadResponse: a redirect that is not allowed, or an answer that cannot be used.
	BadResponse Class = "bad_response"
)

// Error is a failed request. Its text is the class only.
type Error struct{ Class Class }

func (e *Error) Error() string { return "egress: " + string(e.Class) }

// Policy is the installation wide rule for outgoing requests. A nil *Policy is
// valid and is the default: no exception.
type Policy struct {
	hosts     map[string]bool // "name": every port the caller allows, and the address rule is relaxed
	hostPorts map[string]bool // "name:port": that port too
	nets      []netip.Prefix
	// loopbackHTTP lets requests go to loopback addresses over plain http on
	// any port. For tests and local development only.
	loopbackHTTP bool
}

// ParsePolicy builds a Policy from allow-list entries (see ParseAllowList) and
// the loopback flag. Errors never contain a value other than the position.
func ParsePolicy(entries []string, allowLoopbackHTTP bool) (*Policy, error) {
	p := &Policy{hosts: map[string]bool{}, hostPorts: map[string]bool{}, loopbackHTTP: allowLoopbackHTTP}
	for i, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if err := p.add(e); err != nil {
			return nil, fmt.Errorf("outbound allowed hosts: entry %d: %w", i+1, err)
		}
	}
	return p, nil
}

// ParseAllowList reads the value of TUGRA_OUTBOUND_ALLOWED_HOSTS: comma
// separated host names, host:port, addresses or CIDR ranges, such as
// "idp.internal.example,ldap.example.com:636,10.20.0.0/16". An empty value is
// valid. A range that covers every address is refused. It returns the entries
// in a normal form.
func ParseAllowList(list string) ([]string, error) {
	var out []string
	for _, e := range strings.Split(list, ",") {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	if _, err := ParsePolicy(out, false); err != nil {
		return nil, err
	}
	return out, nil
}

// LoopbackHTTP tells whether the loopback flag is on.
func (p *Policy) LoopbackHTTP() bool { return p != nil && p.loopbackHTTP }

func (p *Policy) add(e string) error {
	if strings.Contains(e, "/") {
		pre, err := netip.ParsePrefix(e)
		if err != nil || pre.Bits() == 0 {
			return errors.New("not a CIDR range, or a range that covers every address")
		}
		p.nets = append(p.nets, pre.Masked())
		return nil
	}
	if a, err := netip.ParseAddr(e); err == nil {
		p.nets = append(p.nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		return nil
	}
	host, port, err := splitHostPort(e)
	if err != nil {
		return err
	}
	if a, err := netip.ParseAddr(host); err == nil { // [::1]:8443 or 10.0.0.1:8443
		if port == "" {
			return errors.New("bad host")
		}
		p.nets = append(p.nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		p.hostPorts[a.Unmap().String()+":"+port] = true
		return nil
	}
	if !validHostName(host) {
		return errors.New("not a host name, host:port, address or CIDR range")
	}
	if port == "" {
		p.hosts[host] = true
	} else {
		p.hostPorts[host+":"+port] = true
	}
	return nil
}

// splitHostPort splits "host", "host:port" and "[v6]:port". The host is
// lower case without a trailing dot; the port is "" or a number from 1 to 65535.
func splitHostPort(s string) (host, port string, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return "", "", errors.New("bad host")
		}
		host, s = s[1:end], s[end+1:]
		if s != "" {
			if s[0] != ':' {
				return "", "", errors.New("bad host")
			}
			port = s[1:]
		}
	case strings.Count(s, ":") == 1:
		host, port, _ = strings.Cut(s, ":")
	default:
		host = s
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if port != "" || strings.HasSuffix(s, ":") {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", "", errors.New("bad port")
		}
	}
	return host, port, nil
}

func validHostName(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return true
}

// hostAllowed tells whether the name (lower case, no trailing dot) is listed,
// with or without this port.
func (p *Policy) hostAllowed(host string, port uint16) bool {
	if p == nil {
		return false
	}
	return p.hosts[host] || p.hostPorts[host+":"+strconv.Itoa(int(port))]
}

// portListed tells whether an entry names this host and port, which allows the port.
func (p *Policy) portListed(host string, port uint16) bool {
	return p != nil && p.hostPorts[host+":"+strconv.Itoa(int(port))]
}

func (p *Policy) addrAllowed(a netip.Addr) bool {
	if p == nil {
		return false
	}
	for _, n := range p.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// blockedRanges are the ranges that are not public unicast addresses, besides
// the ones that netip already knows (loopback, private, link-local, multicast,
// unspecified). IPv4-mapped IPv6 addresses are unmapped before the check.
var blockedRanges = mustPrefixes(
	"0.0.0.0/8",       // "this" network
	"100.64.0.0/10",   // shared address space (CGNAT)
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved, and the broadcast address
	"::/96",           // IPv4-compatible
	"64:ff9b::/96",    // NAT64: carries an IPv4 address
	"64:ff9b:1::/48",
	"100::/64", // discard
	"2001::/32",
	"2001:db8::/32", // documentation
	"2002::/16",     // 6to4: carries an IPv4 address
	"fec0::/10",     // site-local, deprecated
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, v := range s {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// Blocked tells whether a is not a public unicast address: loopback, private
// (RFC 1918, unique local), link-local (including 169.254.169.254 and
// fd00:ec2::254, the metadata services), CGNAT, multicast, unspecified,
// reserved, or an IPv4-mapped IPv6 form of any of these.
func Blocked(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || !a.IsGlobalUnicast() {
		return true
	}
	for _, r := range blockedRanges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// blockedName tells whether a host name stands for the local network.
func blockedName(h string) bool {
	if h == "localhost" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".localdomain", ".home.arpa"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func isLoopbackLiteral(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}
