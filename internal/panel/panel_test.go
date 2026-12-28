package panel

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/tugrahq/tugra/internal/secheaders"
)

// build is what Vite makes: a start page, and files with a hash in the name.
var build = fstest.MapFS{
	"index.html":            {Data: []byte(`<!doctype html><script type="module" src="/admin/assets/index-abc.js"></script>`)},
	"assets/index-abc.js":   {Data: []byte("console.log(1)")},
	"assets/index-abc.css":  {Data: []byte("body{}")},
	"assets/blob-abc.xyz12": {Data: []byte("data")},
	".gitkeep":              {Data: nil},
	"secret/.hidden":        {Data: []byte("x")},
}

func get(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
	return w
}

func TestServesTheBuild(t *testing.T) {
	h := handler(build)
	for _, c := range []struct {
		target, contentType, cache string
		body                       string
	}{
		{"/admin/", "text/html; charset=utf-8", "no-store", "<script"},
		{"/admin/assets/index-abc.js", "text/javascript", "public, max-age=31536000, immutable", "console.log"},
		{"/admin/assets/index-abc.css", "text/css; charset=utf-8", "public, max-age=31536000, immutable", "body{}"},
		{"/admin/assets/blob-abc.xyz12", "application/octet-stream", "public, max-age=31536000, immutable", "data"},
		// A route of the app, which has no file.
		{"/admin/users", "text/html; charset=utf-8", "no-store", "<script"},
		{"/admin/users/7/", "text/html; charset=utf-8", "no-store", "<script"},
	} {
		w := get(t, h, http.MethodGet, c.target)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("%s: %d %q", c.target, w.Code, w.Body.String())
		}
		if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, c.contentType) {
			t.Errorf("%s: Content-Type = %q, want %q", c.target, got, c.contentType)
		}
		if got := w.Header().Get("Cache-Control"); got != c.cache {
			t.Errorf("%s: Cache-Control = %q, want %q", c.target, got, c.cache)
		}
	}
}

// passkeysAllowed is the policy of a page that may use a passkey.
func passkeysAllowed() string {
	h := http.Header{}
	secheaders.AllowPasskeys(h)
	return h.Get("Permissions-Policy")
}

func TestHeadersOnEveryAnswer(t *testing.T) {
	h := handler(build)
	for _, target := range []string{"/admin/", "/admin/assets/index-abc.js", "/admin/missing.js", "/admin/../etc/passwd"} {
		w := get(t, h, http.MethodGet, target)
		for name, want := range map[string]string{
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"X-Content-Type-Options": "nosniff",
			"Permissions-Policy":     passkeysAllowed(),
			// Nobody opens the panel in a popup, so its window is isolated.
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := w.Header().Get(name); got != want {
				t.Errorf("%s: %s = %q, want %q", target, name, got, want)
			}
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: policy %q lacks %q", target, csp, want)
			}
		}
		// data: is for images only: the logo of a tenant is a data URI.
		if !strings.Contains(csp, "img-src 'self' data:;") || strings.Count(csp, "data:") != 1 {
			t.Errorf("%s: policy %q does not allow data: for images only", target, csp)
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "http") || strings.Contains(csp, "*") {
			t.Errorf("%s: policy %q allows inline code or another host", target, csp)
		}
	}
	if got := get(t, h, http.MethodGet, "/admin/").Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("start page Cache-Control = %q", got)
	}
}

func TestUnknownPathsAreNotFound(t *testing.T) {
	h := handler(build)
	for _, target := range []string{
		"/admin/missing.js",
		"/admin/assets/other.css",
		"/admin/.gitkeep",
		"/admin/secret/.hidden",
		"/admin/..%2f..%2fetc%2fpasswd.txt",
		"/admin/assets/../../go.mod",
		"/admin//assets/index-abc.js",
		"/admin/assets\\index-abc.js",
		"/other/index.html",
	} {
		w := get(t, h, http.MethodGet, target)
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", target, w.Code)
		}
	}
}

func TestOnlyReadMethods(t *testing.T) {
	h := handler(build)
	if w := get(t, h, http.MethodHead, "/admin/"); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d with %d bytes", w.Code, w.Body.Len())
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		w := get(t, h, m, "/admin/")
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s: %d, Allow %q", m, w.Code, w.Header().Get("Allow"))
		}
	}
}

func TestNotBuilt(t *testing.T) {
	h := handler(fstest.MapFS{".gitkeep": {}})
	for _, target := range []string{"/admin/", "/admin/anything", "/admin/assets/index.js"} {
		w := get(t, h, http.MethodGet, target)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "was not built") {
			t.Errorf("%s: %d %q", target, w.Code, w.Body.String())
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: headers %v", target, w.Header())
		}
		// Only the style of the page is allowed in line, by its hash, and nothing else changes.
		csp := w.Header().Get("Content-Security-Policy")
		sum := sha256.Sum256([]byte(notBuiltStyle))
		hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !strings.Contains(csp, "style-src "+hash+";") || strings.Replace(csp, hash, "'self'", 1) != policy || !strings.Contains(w.Body.String(), "<style>"+notBuiltStyle+"</style>") {
			t.Errorf("%s: policy %q", target, csp)
		}
	}
	if w := get(t, h, http.MethodPost, "/admin/"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
}

// The test binary of a clean checkout has no build, and a checkout that was
// built has one. Either way the embedded handler answers.
func TestEmbedded(t *testing.T) {
	w := get(t, Handler(), http.MethodGet, "/admin/")
	if w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	want := "was not built"
	if Built() {
		want = `id="root"`
	}
	if !strings.Contains(w.Body.String(), want) {
		t.Errorf("body %q lacks %q", w.Body.String(), want)
	}
}

func TestIndexIsNotAnAsset(t *testing.T) {
	if built(fstest.MapFS{"index.html": {Mode: fs.ModeDir}}) {
		t.Error("a directory-like index.html counts as built")
	}
}
