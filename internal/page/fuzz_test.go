package page_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tugrahq/tugra/internal/page"
)

func FuzzSameOrigin(f *testing.F) {
	for _, seed := range [][3]string{
		{"https://id.example.com", "same-origin", "https://id.example.com"},
		{"null", "", "https://id.example.com"},
		{"", "", ""},
		{"https://id.example.com", "", "%%%"},
		{"https://id.example.com:443", "cross-site", "https://id.example.com/p"},
		{"\x00", "\x00", "\x00"},
	} {
		f.Add(seed[0], seed[1], seed[2])
	}
	f.Fuzz(func(t *testing.T, origin, site, public string) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header["Origin"] = []string{origin}
		r.Header["Sec-Fetch-Site"] = []string{site}
		if page.SameOrigin(r, public) && site != "" && site != "same-origin" {
			t.Fatalf("accepted Sec-Fetch-Site %q", site)
		}
	})
}

func FuzzCSRFValid(f *testing.F) {
	c := page.NewCSRF([]byte("0123456789abcdef0123456789abcdef"))
	f.Add("acme", "id", c.Token("acme", "id"))
	f.Add("acme", "id", "")
	f.Add("", "", "\x00")
	f.Fuzz(func(t *testing.T, tenant, bound, token string) {
		if c.Valid(tenant, bound, token) && token != c.Token(tenant, bound) {
			t.Fatalf("accepted %q for %q %q", token, tenant, bound)
		}
	})
}
