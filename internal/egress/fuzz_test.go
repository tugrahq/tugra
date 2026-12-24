package egress

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzParseAllowList(f *testing.F) {
	for _, s := range []string{"", "a.example", "a.example:443,10.0.0.0/8", "[::1]:8443", "0.0.0.0/0", ",,", "a:b:c", "A.B.", "::1", "%zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		list, err := ParseAllowList(s)
		if err != nil {
			if list != nil {
				t.Fatal("entries with an error")
			}
			return
		}
		// What is accepted is accepted again, and never covers every address.
		p, err := ParsePolicy(list, false)
		if err != nil {
			t.Fatalf("accepted list %q is refused when parsed again: %v", list, err)
		}
		for _, n := range p.nets {
			if n.Bits() == 0 {
				t.Fatalf("%q covers every address", s)
			}
		}
	})
}

func FuzzCheckURL(f *testing.F) {
	for _, s := range []string{
		"https://idp.example.com/", "http://127.0.0.1/", "https://u:p@a.example/", "https://a.example/#x", "https://a.example:99999/",
		"https://[::1]/", "//a.example", "https://LOCALHOST./", "https://a.example:/", "https://%61.example/",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if CheckURL(raw, Options{}) != nil {
			return
		}
		// With the default options an accepted URL is https, without user
		// info or fragment, on port 443, and not a local name.
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("accepted %q that does not parse", raw)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if u.Scheme != "https" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") ||
			(u.Port() != "" && u.Port() != "443") || host == "" || blockedName(host) {
			t.Fatalf("accepted %q", raw)
		}
	})
}
