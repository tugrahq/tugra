package page_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/page"
)

var logoURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("\x89PNG not checked here"))

func render(brand *page.Brand) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var w http.ResponseWriter = rec
	if brand != nil {
		w = page.Branded(rec, func() page.Brand { return *brand })
	}
	page.Error(w, http.StatusOK, i18n.M("common.cannot_sign_in"), i18n.M("common.try_moment"))
	return rec
}

func TestPagesShowTheBranding(t *testing.T) {
	rec := render(&page.Brand{Title: "Acme Inc", Logo: logoURI})
	body := rec.Body.String()
	for _, want := range []string{"<title>Cannot sign in - Acme Inc</title>", `<img src="data:image/png;base64,`, `alt=""`, "<p>Acme Inc</p>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q:\n%s", want, body)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "; img-src data:") || strings.Contains(csp, "http") {
		t.Errorf("policy %q", csp)
	}

	body = render(&page.Brand{Logo: logoURI}).Body.String()
	if !strings.Contains(body, `alt="Logo"`) || !strings.Contains(body, "<title>Cannot sign in</title>") {
		t.Errorf("a logo without a title:\n%s", body)
	}
}

func TestPagesWithoutBranding(t *testing.T) {
	for name, brand := range map[string]*page.Brand{"no brander": nil, "nothing set": {}} {
		rec := render(brand)
		body := rec.Body.String()
		if !strings.Contains(body, "<title>Cannot sign in</title>") || strings.Contains(body, "<header") || strings.Contains(body, "<img") {
			t.Errorf("%s:\n%s", name, body)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "img-src") {
			t.Errorf("%s: policy %q", name, csp)
		}
	}
}

func TestBrandingIsInert(t *testing.T) {
	const payload = `</title><script>alert(1)</script>"><img src=x onerror=alert(1)>`
	body := render(&page.Brand{Title: payload}).Body.String()
	for _, bad := range []string{"<script", "<img", "</title><"} {
		if strings.Contains(body, bad) {
			t.Errorf("the title is not escaped, the page contains %q:\n%s", bad, body)
		}
	}
	// A logo that is not a PNG or JPEG data URI never reaches the page, whatever
	// is stored.
	for _, logo := range []string{
		"javascript:alert(1)", "https://example.com/logo.png", "data:text/html;base64,PHNjcmlwdD4=",
		"data:image/svg+xml;base64,PHN2Zy8+", `data:image/png;base64,AAAA"><script>`, "data:image/png;base64,", "AAAA",
	} {
		rec := render(&page.Brand{Logo: logo})
		if body := rec.Body.String(); strings.Contains(body, "<img") || strings.Contains(body, "<script") {
			t.Errorf("%q was rendered:\n%s", logo, body)
		}
	}
}

// The writer is still usable by http.ResponseController.
func TestBrandedUnwraps(t *testing.T) {
	rec := httptest.NewRecorder()
	w := page.Branded(rec, func() page.Brand { return page.Brand{} })
	if err := http.NewResponseController(w).Flush(); err != nil || !rec.Flushed {
		t.Errorf("flush: %v", err)
	}
}

// The product name on a page is one plain-text partial: no mark, no image. A
// tenant that has its own title or logo replaces it, as before the redesign.
func TestWordmarkIsPlainTextAndGivesWayToTheBrand(t *testing.T) {
	body := render(nil).Body.String()
	if !strings.Contains(body, `<div class="wordmark">Tugra</div>`) {
		t.Errorf("no wordmark:\n%s", body)
	}
	if strings.Count(body, "Tugra") != 1 || strings.Contains(body, "<svg") || strings.Contains(body, "<img") {
		t.Errorf("the wordmark is more than the text:\n%s", body)
	}
	for _, brand := range []page.Brand{{Title: "Acme Inc"}, {Logo: logoURI}} {
		if got := render(&brand).Body.String(); strings.Contains(got, "wordmark\">") || strings.Contains(got, ">Tugra<") {
			t.Errorf("the wordmark shows beside the brand %+v:\n%s", brand, got)
		}
	}
}

func TestStyleNeedsNoRelaxedPolicy(t *testing.T) {
	body := render(nil).Body.String()
	if strings.Contains(body, "style=") || strings.Contains(body, "<script") || strings.Contains(body, "@import") || strings.Contains(body, "url(") {
		t.Errorf("the page has inline style attributes, scripts or loads something:\n%s", body)
	}
	if !strings.Contains(body, "prefers-reduced-motion") || !strings.Contains(body, "prefers-color-scheme:dark") {
		t.Errorf("the style does not follow the system:\n%s", body)
	}
}
