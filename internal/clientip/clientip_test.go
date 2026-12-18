package clientip_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

func resolver(t *testing.T, list string) *clientip.Resolver {
	t.Helper()
	trusted, err := clientip.ParseList(list)
	if err != nil {
		t.Fatal(err)
	}
	return clientip.New(trusted)
}

func request(peer string, xff ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = peer
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestAddr(t *testing.T) {
	for name, c := range map[string]struct {
		trusted string
		peer    string
		xff     []string
		want    string // empty: unknown
	}{
		"no proxies, no header":                  {"", "203.0.113.7:5555", nil, "203.0.113.7"},
		"no proxies, forged header":              {"", "203.0.113.7:5555", []string{"1.2.3.4"}, "203.0.113.7"},
		"untrusted peer, forged header":          {"10.0.0.0/8", "203.0.113.7:5555", []string{"1.2.3.4"}, "203.0.113.7"},
		"trusted peer, one hop":                  {"10.0.0.0/8", "10.0.0.1:443", []string{"198.51.100.9"}, "198.51.100.9"},
		"trusted peer, missing header":           {"10.0.0.0/8", "10.0.0.1:443", nil, "10.0.0.1"},
		"trusted peer, empty header":             {"10.0.0.0/8", "10.0.0.1:443", []string{""}, "10.0.0.1"},
		"client forges, proxy appends":           {"10.0.0.0/8", "10.0.0.1:443", []string{"1.2.3.4, 198.51.100.9"}, "198.51.100.9"},
		"chain of trusted proxies":               {"10.0.0.0/8", "10.0.0.1:443", []string{"198.51.100.9, 10.0.0.7, 10.0.0.8"}, "198.51.100.9"},
		"several header lines":                   {"10.0.0.0/8", "10.0.0.1:443", []string{"1.2.3.4", "198.51.100.9, 10.0.0.7"}, "198.51.100.9"},
		"all trusted, leftmost wins":             {"10.0.0.0/8", "10.0.0.1:443", []string{"10.0.0.5, 10.0.0.7"}, "10.0.0.5"},
		"garbage entry stops the walk":           {"10.0.0.0/8", "10.0.0.1:443", []string{"198.51.100.9, nonsense, 10.0.0.7"}, "10.0.0.7"},
		"garbage as the only entry":              {"10.0.0.0/8", "10.0.0.1:443", []string{"nonsense"}, "10.0.0.1"},
		"ipv6 client behind ipv4 proxy":          {"10.0.0.0/8", "10.0.0.1:443", []string{"2001:db8::1"}, "2001:db8::1"},
		"ipv6 peer, trusted ipv6 range":          {"fd00::/8", "[fd00::1]:443", []string{"2001:db8::2, fd00::5"}, "2001:db8::2"},
		"ipv6 peer, untrusted":                   {"fd00::/8", "[2001:db8::9]:443", []string{"1.2.3.4"}, "2001:db8::9"},
		"mapped ipv4 peer matches ipv4 range":    {"10.0.0.0/8", "[::ffff:10.0.0.1]:443", []string{"198.51.100.9"}, "198.51.100.9"},
		"mapped ipv4 client is unmapped":         {"10.0.0.0/8", "10.0.0.1:443", []string{"::ffff:198.51.100.9"}, "198.51.100.9"},
		"zone is dropped":                        {"10.0.0.0/8", "10.0.0.1:443", []string{"fe80::1%eth0"}, "fe80::1"},
		"single address as a trusted proxy":      {"192.0.2.1", "192.0.2.1:80", []string{"198.51.100.9"}, "198.51.100.9"},
		"single address does not trust its peer": {"192.0.2.1", "192.0.2.2:80", []string{"198.51.100.9"}, "192.0.2.2"},
		"peer without a port":                    {"", "203.0.113.7", nil, "203.0.113.7"},
		"peer that is not an address":            {"10.0.0.0/8", "unix", []string{"1.2.3.4"}, ""},
		"empty peer":                             {"10.0.0.0/8", "", nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := resolver(t, c.trusted).Addr(request(c.peer, c.xff...))
			if c.want == "" {
				if got.IsValid() {
					t.Fatalf("got %v, want unknown", got)
				}
				return
			}
			if got != netip.MustParseAddr(c.want) {
				t.Fatalf("got %v, want %s", got, c.want)
			}
		})
	}
}

func TestParseList(t *testing.T) {
	got, err := clientip.ParseList(" 10.0.0.0/8 , 192.0.2.1,2001:db8::/32,, ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.0.2.1/32", "2001:db8::/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("entry %d = %v, want %s", i, got[i], want[i])
		}
	}
	if got, err := clientip.ParseList(""); err != nil || len(got) != 0 {
		t.Errorf("empty list = %v, %v", got, err)
	}
	for _, bad := range []string{"nonsense", "10.0.0.0/33", "10.0.0.0/8,x", "10.0.0.1/8", "0.0.0.0/0", "::/0", "fe80::1%eth0"} {
		if _, err := clientip.ParseList(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestListErrorsDoNotRepeatTheValue(t *testing.T) {
	_, err := clientip.ParseList("secret-looking-value")
	if err == nil || strings.Contains(err.Error(), "secret-looking") {
		t.Fatalf("err = %v", err)
	}
}

// The limiter counts the address that the resolver returns, so a client behind
// no trusted proxy cannot get a fresh counter by changing a header.
func TestRateLimitIsKeyedByTheResolvedAddress(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "acme"); err != nil {
		t.Fatal(err)
	}
	limiter := ratelimit.New(pool, bytes.Repeat([]byte{3}, 32))
	attempt := func(res *clientip.Resolver, r *http.Request) bool {
		t.Helper()
		_, err := limiter.Allow(ctx, ratelimit.SignIn, "acme", ratelimit.Subjects{Source: res.Addr(r)})
		var limited *ratelimit.LimitedError
		if err != nil && !errors.As(err, &limited) {
			t.Fatal(err)
		}
		return err == nil
	}
	exhaust := func(res *clientip.Resolver, peer string, forge func(i int) string) {
		t.Helper()
		for i := range 20 {
			if !attempt(res, request(peer, forge(i))) {
				t.Fatalf("attempt %d was refused early", i+1)
			}
		}
	}

	// No trusted proxy: the forged header changes nothing.
	none := resolver(t, "")
	exhaust(none, "203.0.113.7:1000", func(i int) string { return "1.2.3." + string(rune('0'+i%10)) })
	if attempt(none, request("203.0.113.7:2000", "9.9.9.9")) {
		t.Error("a forged header gave an untrusted peer a new counter")
	}
	if !attempt(none, request("203.0.113.8:2000")) {
		t.Error("another address is limited")
	}

	// Behind a trusted proxy the client counts, not the proxy.
	behind := resolver(t, "10.0.0.0/8")
	exhaust(behind, "10.0.0.1:443", func(int) string { return "198.51.100.9" })
	if attempt(behind, request("10.0.0.2:443", "198.51.100.9")) {
		t.Error("the same client through another proxy has a new counter")
	}
	if !attempt(behind, request("10.0.0.1:443", "198.51.100.10")) {
		t.Error("another client behind the same proxy is limited")
	}
}
