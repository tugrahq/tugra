package idpstore_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/idpstore"
)

// FuzzCheckIssuer: an issuer that is accepted is a plain absolute URL that
// is not one of the multi-tenant issuers of Microsoft, and the check never
// panics.
func FuzzCheckIssuer(f *testing.F) {
	for _, s := range []string{
		"", "https://idp.example.com", "https://idp.example.com/", "http://x", "https://u:p@x.example", "https://x.example?q=1",
		"https://login.microsoftonline.com/common/v2.0", "https://login.microsoftonline.com/{tenantid}/v2.0", "https://x.example/a b", "https:x", "https://[::1]:443",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if idpstore.CheckIssuer(s) != nil {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(s, "/") || strings.ContainsAny(s, "{} #") {
			t.Fatalf("accepted %q", s)
		}
		if h := strings.ToLower(u.Hostname()); h == "login.microsoftonline.com" {
			first, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
			switch strings.ToLower(first) {
			case "common", "organizations", "consumers":
				t.Fatalf("accepted the multi-tenant issuer %q", s)
			}
		}
	})
}

// FuzzSlug: what is a slug is made of the allowed characters only, and is
// never a name that a path or a type could be taken for.
func FuzzSlug(f *testing.F) {
	for _, s := range []string{"", "corp", "google", "a--b", "Corp", "a/b", "oidc", strings.Repeat("a", 40)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if !idpstore.Slug(s) {
			return
		}
		if len(s) < 3 || len(s) > 32 || strings.Contains(s, "--") || strings.ToLower(s) != s || strings.ContainsAny(s, "/.\\_ \x00") {
			t.Fatalf("accepted %q", s)
		}
		switch s {
		case "google", "apple", "oidc", "social", "callback", "test":
			t.Fatalf("accepted the reserved %q", s)
		}
	})
}
