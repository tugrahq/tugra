package idp

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzMicrosoftTenant: a tenant setting that passes is either a fixed word or a
// GUID, and then it adds one path segment to the endpoint and nothing else.
func FuzzMicrosoftTenant(f *testing.F) {
	for _, s := range []string{"common", "organizations", "consumers", MicrosoftPersonalTenant, "../x", "a/b", "a?b=c", "a#b", "", "%2e%2e", "COMMON", "x\x00y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, tenant string) {
		const ep = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
		got, ok := atTenant(ep, tenant)
		if ValidMicrosoftTenant(tenant) != ok {
			t.Fatalf("%q: valid %v, replaced %v", tenant, ValidMicrosoftTenant(tenant), ok)
		}
		if !ok {
			return
		}
		u, err := url.Parse(got)
		if err != nil || u.Host != "login.microsoftonline.com" || u.RawQuery != "" || u.Fragment != "" || strings.Count(u.Path, "/") != 4 || strings.Contains(got, "..") {
			t.Fatalf("%q gives %q", tenant, got)
		}
	})
}
