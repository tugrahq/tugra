// Package clientip finds the IP address of the client of a request, behind
// reverse proxies that the operator trusts.
package clientip

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Resolver finds client addresses. It is safe for concurrent use.
type Resolver struct {
	trusted []netip.Prefix
}

// New returns a Resolver that trusts the forwarding header of requests from
// the given proxies. With none, it always uses the address of the peer.
func New(trusted []netip.Prefix) *Resolver {
	return &Resolver{trusted: trusted}
}

// ParseList reads a comma separated list of CIDR ranges and single addresses,
// which is the value of TUGRA_TRUSTED_PROXIES. An empty list is valid. A range
// that covers every address is refused, because it would trust anybody. Errors
// never contain the value.
func ParseList(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, entry := range strings.Split(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		p, err := parseEntry(entry)
		if err != nil {
			return nil, errors.New("TUGRA_TRUSTED_PROXIES must be a comma separated list of CIDR ranges or addresses, none of them /0")
		}
		out = append(out, p)
	}
	return out, nil
}

func parseEntry(entry string) (netip.Prefix, error) {
	if !strings.Contains(entry, "/") {
		a, err := netip.ParseAddr(entry)
		if err != nil || a.Zone() != "" {
			return netip.Prefix{}, errors.New("bad address")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(entry)
	if err != nil || p.Bits() == 0 || p.Addr().Zone() != "" || p != p.Masked() {
		return netip.Prefix{}, errors.New("bad range")
	}
	return p, nil
}

func (r *Resolver) isTrusted(a netip.Addr) bool {
	for _, p := range r.trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Addr returns the address of the client of req, or an invalid address if it
// is not known.
//
// The peer of the connection is the client, unless it is a trusted proxy. Then
// the X-Forwarded-For header is read from the right: every trusted proxy adds
// the address it got the request from, so the first address that is not a
// trusted proxy is the client, and what stands left of it was written by the
// client and is not believed. If every address is trusted, the leftmost is
// used. An entry that is not an address stops the walk at the address before
// it.
func (r *Resolver) Addr(req *http.Request) netip.Addr {
	peer := parse(peerHost(req.RemoteAddr))
	if !peer.IsValid() || !r.isTrusted(peer) {
		return peer
	}
	var hops []string
	for _, v := range req.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	current := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a := parse(strings.TrimSpace(hops[i]))
		if !a.IsValid() {
			return current
		}
		if !r.isTrusted(a) {
			return a
		}
		current = a
	}
	return current
}

func peerHost(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}

// parse returns an invalid address for anything that is not an address. It
// drops the IPv6 zone and the IPv4-in-IPv6 form, so that one address has one
// spelling.
func parse(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}
	}
	return a.WithZone("").Unmap()
}
