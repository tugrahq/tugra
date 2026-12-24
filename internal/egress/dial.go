package egress

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Defaults of Options.
const (
	DefaultMaxBody = 1 << 20 // 1 MiB
	DefaultTimeout = 5 * time.Second
	connectTimeout = 5 * time.Second
)

// Resolver looks up the addresses of a host name. *net.Resolver is one.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options are what a caller chooses. The zero value is the safe default: https
// on port 443, 1 MiB, 5 seconds, no exception.
type Options struct {
	// Purpose names the caller for the metric, such as "logout" or "oidc".
	Purpose string
	// Policy is the installation setting. nil means no exception.
	Policy *Policy
	// Ports are the ports allowed besides 443 (for example 636 for LDAPS). 443
	// is always allowed.
	Ports []uint16
	// MaxBody is the largest answer in bytes, after decompression. Zero is
	// DefaultMaxBody.
	MaxBody int64
	// Timeout is the total time of a request, redirects and reading the body
	// included. Zero is DefaultTimeout.
	Timeout time.Duration
	// Resolver replaces the system resolver, for tests.
	Resolver Resolver
	// Observe is called once per request with its class, or "" when it worked.
	// Tugra passes metrics.EgressRequest.
	Observe func(purpose string, class Class)

	// dial replaces the connection, for the tests of the dialer.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return DefaultTimeout
}

func (o Options) maxBody() int64 {
	if o.MaxBody > 0 {
		return o.MaxBody
	}
	return DefaultMaxBody
}

func (o Options) portAllowed(port uint16) bool {
	if port == 443 {
		return true
	}
	for _, p := range o.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// Dialer connects to checked addresses only. It is for protocols other than
// HTTP (LDAP) and is what the HTTP client uses. It is safe for concurrent use.
type Dialer struct{ o Options }

// NewDialer returns a Dialer for the options.
func NewDialer(o Options) *Dialer { return &Dialer{o: o} }

// DialContext resolves the host of address once, refuses it with a *Error of
// class BlockedAddress when the port, the name or any resolved address is not
// allowed, and connects to the address that was checked. network must be tcp,
// tcp4 or tcp6.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, &Error{Unreachable}
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &Error{Unreachable}
	}
	n, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || n == 0 {
		return nil, &Error{BlockedAddress}
	}
	port := uint16(n)
	host = strings.TrimSuffix(strings.ToLower(host), ".")

	addrs, err := d.resolve(ctx, host, network, port)
	if err != nil {
		return nil, err
	}
	var lastErr error = &Error{Unreachable}
	for _, a := range addrs {
		conn, err := d.connect(ctx, network, netip.AddrPortFrom(a, port).String())
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// resolve returns the addresses of host after every rule has been applied to
// all of them: one forbidden address in the answer refuses the whole host, so
// that a name which also points inside cannot be used.
func (d *Dialer) resolve(ctx context.Context, host, network string, port uint16) ([]netip.Addr, error) {
	p := d.o.Policy
	listedHost := p.hostAllowed(host, port)
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap().WithZone("")
		host = a.String()
		addrs = []netip.Addr{a}
	} else {
		localName := host == "localhost" || strings.HasSuffix(host, ".localhost")
		if blockedName(host) && !listedHost && (!p.LoopbackHTTP() || !localName) {
			return nil, &Error{BlockedAddress}
		}
		var r Resolver = net.DefaultResolver
		if d.o.Resolver != nil {
			r = d.o.Resolver
		}
		addrs, err = r.LookupNetIP(ctx, "ip", host)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, &Error{Unreachable}
		}
	}

	var out []netip.Addr
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if !d.allowed(a, host, listedHost, port) {
			return nil, &Error{BlockedAddress}
		}
		if (network == "tcp4" && !a.Is4()) || (network == "tcp6" && !a.Is6()) {
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, &Error{Unreachable}
	}
	return out, nil
}

// allowed applies the port rule and the address rule to one address.
func (d *Dialer) allowed(a netip.Addr, host string, listedHost bool, port uint16) bool {
	p := d.o.Policy
	if p.LoopbackHTTP() && a.IsLoopback() {
		return true
	}
	if !d.o.portAllowed(port) && !p.portListed(host, port) && !p.portListed(a.String(), port) {
		return false
	}
	return !Blocked(a) || listedHost || p.addrAllowed(a)
}

func (d *Dialer) connect(ctx context.Context, network, address string) (net.Conn, error) {
	if d.o.dial != nil {
		return d.o.dial(ctx, network, address)
	}
	nd := net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}
	return nd.DialContext(ctx, network, address)
}
