package page_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/secheaders"
)

func TestRenderSendsTheSecurityHeaders(t *testing.T) {
	tmpl, err := page.Parse(`{{define "content"}}<p>{{.}}</p>{{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	tmpl.Render(w, http.StatusTeapot, i18n.M("common.continue"), "<script>alert(1)</script>")
	res := w.Result()
	if res.StatusCode != http.StatusTeapot {
		t.Errorf("status %d", res.StatusCode)
	}
	for name, want := range map[string]string{
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
		"Pragma":                 "no-cache",
		"X-Content-Type-Options": "nosniff",
		"Content-Type":           "text/html; charset=utf-8",
		"Permissions-Policy":     secheaders.PermissionsPolicy,
		// The pages may be the target of a popup of an application, which must
		// keep its window.opener, so there is no Cross-Origin-Opener-Policy.
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "",
	} {
		if got := res.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	body := w.Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Errorf("the content is not escaped: %s", body)
	}
	if !strings.Contains(body, "<title>Continue</title>") || !strings.Contains(body, `lang="en"`) {
		t.Errorf("title or language missing: %s", body)
	}
}

func TestContentSecurityPolicyAllowsOnlyItsOwnStyle(t *testing.T) {
	tmpl, err := page.Parse(`{{define "content"}}x{{end}}`)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	tmpl.Render(w, http.StatusOK, nil, nil)
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy %q lacks %q", csp, want)
		}
	}
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "http:", "https:", "*"} {
		if strings.Contains(csp, bad) {
			t.Errorf("policy %q contains %q", csp, bad)
		}
	}
	m := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("the page has no style element")
	}
	sum := sha256.Sum256([]byte(m[1]))
	if want := "style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(csp, want) {
		t.Errorf("policy %q does not name the hash of the style (%s)", csp, want)
	}
	// Nothing is loaded from elsewhere, and no script runs.
	body := w.Body.String()
	for _, bad := range []string{"<script", "<link", "<img", "<iframe", "http://", "https://", " onclick", "javascript:"} {
		if strings.Contains(body, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
}

func TestErrorPageSaysWhatWentWrongAndNeverRedirects(t *testing.T) {
	w := httptest.NewRecorder()
	page.Error(w, http.StatusBadRequest, i18n.M("common.cannot_sign_in"), i18n.M("oauth.request_invalid", "reason", "The request <b>expired</b>"))
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Fatalf("status %d, location %q", w.Code, w.Header().Get("Location"))
	}
	body := w.Body.String()
	if !strings.Contains(body, "<h1>Cannot sign in</h1>") || !strings.Contains(body, "&lt;b&gt;expired&lt;/b&gt;") {
		t.Errorf("body %s", body)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("the error page can be framed")
	}
}

func TestParseRejectsATemplateWithoutContent(t *testing.T) {
	if _, err := page.Parse(`{{define "other"}}x{{end}}`); err == nil {
		t.Error("a template without content was accepted")
	}
	if _, err := page.Parse(`{{define "content"}}{{end`); err == nil {
		t.Error("a broken template was accepted")
	}
}

func TestSameOrigin(t *testing.T) {
	const public = "https://id.example.com/some/prefix"
	for name, c := range map[string]struct {
		origin, site string
		want         bool
	}{
		"same origin by the fetch metadata": {"", "same-origin", true},
		"same origin by both":               {"https://id.example.com", "same-origin", true},
		"same origin by Origin only":        {"https://id.example.com", "", true},
		"other site":                        {"https://evil.example", "cross-site", false},
		"same site is not enough":           {"https://evil.id.example.com", "same-site", false},
		"user typed":                        {"", "none", false},
		"other origin, fetch says same":     {"https://evil.example", "same-origin", false},
		"fetch metadata cross-site":         {"https://id.example.com", "cross-site", false},
		"opaque origin":                     {"null", "", false},
		"opaque origin of a same-site form": {"null", "same-origin", true},
		"opaque origin of a cross-site one": {"null", "cross-site", false},
		"other scheme":                      {"http://id.example.com", "", false},
		"other port":                        {"https://id.example.com:8443", "", false},
		"no evidence":                       {"", "", false},
		"garbage":                           {"%%%", "", false},
		"origin with a path":                {"https://id.example.com/x", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			if c.origin != "" {
				r.Header.Set("Origin", c.origin)
			}
			if c.site != "" {
				r.Header.Set("Sec-Fetch-Site", c.site)
			}
			if got := page.SameOrigin(r, public); got != c.want {
				t.Errorf("SameOrigin = %v, want %v", got, c.want)
			}
		})
	}
	// A bad public URL trusts nobody.
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("Origin", "https://id.example.com")
	if page.SameOrigin(r, "not a url") {
		t.Error("an unusable public URL accepted a request")
	}
}

func TestCSRFTokensAreBoundToTheRequest(t *testing.T) {
	c := page.NewCSRF([]byte("0123456789abcdef0123456789abcdef"))
	token := c.Token("acme", "request-1")
	if token == "" || !c.Valid("acme", "request-1", token) {
		t.Fatal("a token is not valid for its own request")
	}
	if token != c.Token("acme", "request-1") {
		t.Error("the token changes between renders")
	}
	for name, bad := range map[string]bool{
		"other request": c.Valid("acme", "request-2", token),
		"other tenant":  c.Valid("globex", "request-1", token),
		"empty":         c.Valid("acme", "request-1", ""),
		"truncated":     c.Valid("acme", "request-1", token[:len(token)-1]),
		"line break":    c.Valid("acme", "request-1", token[:10]+"\n"+token[10:]),
		"other key":     page.NewCSRF([]byte("another key another key another k")).Valid("acme", "request-1", token),
	} {
		if bad {
			t.Errorf("%s: the token was accepted", name)
		}
	}
	// The same pair of strings cannot be read as another pair.
	if c.Token("a", "bc") == c.Token("ab", "c") {
		t.Error("tenant and request run together")
	}
}

// While the encryption key is rotated, a form of a replica with another first
// key must still be accepted.
func TestCSRFAcceptsEveryKey(t *testing.T) {
	old, current := []byte("0123456789abcdef0123456789abcdef"), []byte("another key another key another k")
	both := page.NewCSRF(current, old)
	for name, issuer := range map[string]page.CSRF{"old": page.NewCSRF(old), "current": page.NewCSRF(current)} {
		if !both.Valid("acme", "request-1", issuer.Token("acme", "request-1")) {
			t.Errorf("the token of the %s key was refused", name)
		}
	}
	if !page.NewCSRF(current).Valid("acme", "request-1", both.Token("acme", "request-1")) {
		t.Error("the token is not signed with the first key")
	}
	if page.NewCSRF().Valid("acme", "request-1", "") {
		t.Error("a CSRF without a key accepted a token")
	}
	if both.Valid("acme", "request-1", page.NewCSRF([]byte("a third key a third key a third!")).Token("acme", "request-1")) {
		t.Error("the token of an unknown key was accepted")
	}
}

func TestPasskeyPageRunsOnlyItsOwnScript(t *testing.T) {
	tmpl := page.MustParse(`{{define "content"}}<p>{{.}}</p>{{end}}`)
	plain := httptest.NewRecorder()
	tmpl.Render(plain, http.StatusOK, nil, "x")
	if strings.Contains(plain.Body.String(), "<script") || strings.Contains(plain.Header().Get("Content-Security-Policy"), "script-src") {
		t.Error("a page without passkeys has a script")
	}
	if got := plain.Header().Get("Permissions-Policy"); got != secheaders.PermissionsPolicy {
		t.Errorf("Permissions-Policy of a plain page: %q", got)
	}

	w := httptest.NewRecorder()
	tmpl.RenderWithPasskeyScript(w, http.StatusOK, nil, "x")
	body := w.Body.String()
	csp := w.Header().Get("Content-Security-Policy")
	m := regexp.MustCompile(`(?s)<script>(.*)</script>`).FindStringSubmatch(body)
	if m == nil || m[1] != page.PasskeyScript || strings.Count(body, "<script") != 1 {
		t.Fatalf("the page has not exactly the script: %s", body)
	}
	sum := sha256.Sum256([]byte(m[1]))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(csp, want) || strings.Contains(csp, "unsafe") || strings.Contains(csp, "connect-src") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("policy %q does not name the hash of the script", csp)
	}
	if got := w.Header().Get("Permissions-Policy"); !strings.Contains(got, "publickey-credentials-create=(self)") || !strings.Contains(got, "publickey-credentials-get=(self)") {
		t.Errorf("Permissions-Policy: %q", got)
	}
	// The script reads nothing it could send anywhere: it has no request.
	for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "sendBeacon", "eval(", "innerHTML"} {
		if strings.Contains(page.PasskeyScript, forbidden) {
			t.Errorf("the script uses %s", forbidden)
		}
	}
}

func TestRenderAutoPostLimitsTheFormAndTheScript(t *testing.T) {
	tmpl := page.MustParse(`{{define "content"}}<form id="post-form" method="post" action="{{.}}"></form>{{end}}`)
	w := httptest.NewRecorder()
	if !tmpl.RenderAutoPost(w, http.StatusOK, i18n.M("saml.signing_in"), "https://app.example.com/acs", "https://app.example.com/acs") {
		t.Fatal("not rendered")
	}
	csp := w.Header().Get("Content-Security-Policy")
	sum := sha256.Sum256([]byte(page.AutoSubmitScript))
	if !strings.Contains(csp, "form-action https://app.example.com") || !strings.Contains(csp, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") ||
		strings.Contains(csp, "unsafe-inline") || !strings.Contains(w.Body.String(), "<script>"+page.AutoSubmitScript+"</script>") {
		t.Errorf("%q\n%s", csp, w.Body.String())
	}
	for _, bad := range []string{"", "/acs", "javascript:alert(1)", "ftp://a.example.com/x", "https://", "%zz"} {
		w := httptest.NewRecorder()
		if tmpl.RenderAutoPost(w, http.StatusOK, nil, "", bad) || w.Body.Len() != 0 {
			t.Errorf("rendered for %q", bad)
		}
	}
	failing := page.MustParse(`{{define "content"}}{{.Missing.Field}}{{end}}`)
	w = httptest.NewRecorder()
	if !failing.RenderAutoPost(w, http.StatusOK, nil, struct{ Missing *struct{ Field string } }{}, "https://a.example.com/") || w.Code != http.StatusInternalServerError {
		t.Errorf("a template that fails: %d", w.Code)
	}
}
