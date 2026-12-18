package clientip

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func FuzzAddr(f *testing.F) {
	for _, seed := range []string{"1.2.3.4", "1.2.3.4, 10.0.0.2", ", ,", "::ffff:1.2.3.4", "fe80::1%eth0", "[::1]", "\x00", "10.0.0.5, nonsense", "2001:db8::1,10.1.1.1"} {
		f.Add(seed, "10.0.0.1:443")
		f.Add(seed, "203.0.113.7:1")
	}
	f.Add("", "")
	r := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	f.Fuzz(func(t *testing.T, header, peer string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", header)
		got := r.Addr(req)
		if !got.IsValid() {
			return
		}
		// One spelling per address, and never a zone.
		if got != got.Unmap() || got.Zone() != "" {
			t.Fatalf("%q from %q: %v is not normal", header, peer, got)
		}
		// A peer that is not trusted is the client, whatever the header says.
		if p := parse(peerHost(peer)); p.IsValid() && !r.isTrusted(p) && got != p {
			t.Fatalf("untrusted peer %v became %v", p, got)
		}
	})
}

func FuzzParseList(f *testing.F) {
	for _, seed := range []string{"10.0.0.0/8", "10.0.0.0/8, 2001:db8::/32", "", ",", "1.2.3.4", "0.0.0.0/0", "x/y", "fe80::1%eth0"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, list string) {
		prefixes, err := ParseList(list)
		if err != nil {
			return
		}
		for _, p := range prefixes {
			if !p.IsValid() || p.Bits() == 0 {
				t.Fatalf("%q gave %v", list, p)
			}
		}
	})
}
