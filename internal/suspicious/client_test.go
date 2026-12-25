package suspicious_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/suspicious"
)

func TestNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.77":          "203.0.113.0/24",
		"203.0.113.1":           "203.0.113.0/24",
		"::ffff:203.0.113.77":   "203.0.113.0/24",
		"2001:db8:1:2:3:4:5:6":  "2001:db8:1::/48",
		"2001:db8:1:ffff::1":    "2001:db8:1::/48",
		"fe80::1%eth0":          "fe80::/48",
		"2001:db8:2::1":         "2001:db8:2::/48",
		"0.0.0.0":               "0.0.0.0/24",
		"198.51.100.255":        "198.51.100.0/24",
		"2001:db8:ffff:ffff::1": "2001:db8:ffff::/48",
	} {
		if got := suspicious.Network(netip.MustParseAddr(in)); got != want {
			t.Errorf("Network(%s) = %q, want %q", in, got, want)
		}
	}
	if got := suspicious.Network(netip.Addr{}); got != "" {
		t.Errorf("an unknown address has network %q", got)
	}
}

func TestBrowserNamesFamilyAndPlatformOnly(t *testing.T) {
	for ua, want := range map[string]string{
		"":    "",
		"   ": "",
		"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":                                                    "Firefox on Linux",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36":               "Chrome on Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0":     "Edge on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15":     "Safari on macOS",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0 Mobile/15E148": "Chrome on iOS",
		"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36 OPR/80":           "Opera on Android",
		"curl/8.5.0": "curl on an unknown system",
		"totally-custom-agent 1.0 (secret-token-xyz)": "an unknown browser on an unknown system",
	} {
		if got := suspicious.Browser(ua); got != want {
			t.Errorf("Browser(%q) = %q, want %q", ua, got, want)
		}
	}
}

// What the header says beyond the words of the list never comes out.
func TestBrowserNeverRepeatsTheHeader(t *testing.T) {
	got := suspicious.Browser("evil\r\nBcc: attacker@example.net <script>alert(1)</script> Firefox/1")
	if got != "Firefox on an unknown system" {
		t.Errorf("%q", got)
	}
}

func TestParseClientDropsWhatIsNotAnAddress(t *testing.T) {
	if c := suspicious.ParseClient("not an address", "x"); c.IP.IsValid() || c.UserAgent != "x" {
		t.Errorf("%+v", c)
	}
	if c := suspicious.ParseClient("::ffff:203.0.113.9", ""); c.IP != netip.MustParseAddr("203.0.113.9") {
		t.Errorf("%+v", c)
	}
}

// The address comes from internal/clientip: the forwarding header counts only
// from a proxy that the operator trusts.
func TestMiddlewareUsesTheTrustedProxyAddress(t *testing.T) {
	var got suspicious.Client
	handler := func(trusted string) http.Handler {
		prefixes, err := clientip.ParseList(trusted)
		if err != nil {
			t.Fatal(err)
		}
		return suspicious.Middleware(clientip.New(prefixes), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = suspicious.ClientFrom(r.Context())
		}))
	}
	serve := func(h http.Handler, peer string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:1) Firefox/1")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	serve(handler("10.0.0.0/8"), "10.1.2.3:4000")
	if got.IP != netip.MustParseAddr("203.0.113.50") || got.UserAgent == "" {
		t.Errorf("behind a trusted proxy: %+v", got)
	}
	serve(handler(""), "198.51.100.7:4000")
	if got.IP != netip.MustParseAddr("198.51.100.7") {
		t.Errorf("a header from a peer that is no proxy was believed: %+v", got)
	}
}
