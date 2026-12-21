package page_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/page"
)

var logoURI = "data:image/png;base64," + base64.StdEncoding.EncodeToString([]byte("\x89PNG not checked here"))

func render(brand *page.Brand) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var w http.ResponseWriter = rec
	if brand != nil {
		w = page.Branded(rec, func() page.Brand { return *brand })
	}
	page.Error(w, http.StatusOK, "A title", "A message.")
	return rec
}

func TestPagesShowTheBranding(t *testing.T) {
	rec := render(&page.Brand{Title: "Acme Inc", Logo: logoURI})
	body := rec.Body.String()
	for _, want := range []string{"<title>A title - Acme Inc</title>", `<img src="data:image/png;base64,`, `alt=""`, "<p>Acme Inc</p>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q:\n%s", want, body)
		}
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "; img-src data:") || strings.Contains(csp, "http") {
		t.Errorf("policy %q", csp)
	}

	body = render(&page.Brand{Logo: logoURI}).Body.String()
	if !strings.Contains(body, `alt="Logo"`) || !strings.Contains(body, "<title>A title</title>") {
		t.Errorf("a logo without a title:\n%s", body)
	}
}

func TestPagesWithoutBranding(t *testing.T) {
	for name, brand := range map[string]*page.Brand{"no brander": nil, "nothing set": {}} {
		rec := render(brand)
		body := rec.Body.String()
		if !strings.Contains(body, "<title>A title</title>") || strings.Contains(body, "<header") || strings.Contains(body, "<img") {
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
