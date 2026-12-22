// Package page is the base of the built-in pages: the layout, the security
// headers, the error page, and the checks that every form needs. The pages are
// server-rendered, need no JavaScript and load nothing from other hosts.
package page

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/url"

	"github.com/tugrahq/tugra/internal/secheaders"
)

// style is the only style of the pages. The policy names its hash, so inline
// style is allowed for it and for nothing else. Sizes are relative, so the pages
// read well at 320 px and when the text is enlarged; the colors keep a contrast
// of at least 4.5 to 1 in the light and the dark scheme.
const style = `
:root{color-scheme:light dark;--bg:#f4f5f7;--card:#fff;--text:#1a1d21;--muted:#4a5159;--line:#8a9199;--accent:#0b5cad;--accent-text:#fff;--error-bg:#fdecea;--error-text:#8a1c14}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--card:#1d2125;--text:#eceef0;--muted:#b4bac1;--line:#79818a;--accent:#7db7f5;--accent-text:#0b1a2a;--error-bg:#3b1d1a;--error-text:#ffb4aa}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--text);font:1rem/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%;max-width:24rem;background:var(--card);padding:1.5rem;border-radius:.5rem;box-shadow:0 1px 3px rgba(0,0,0,.25)}
h1{margin:0 0 1rem;font-size:1.5rem;line-height:1.25}
p{margin:0 0 1rem;overflow-wrap:anywhere}
label{display:block;margin-bottom:.25rem;font-weight:600}
input[type=text],input[type=password],input[type=email]{display:block;width:100%;margin-bottom:1rem;padding:.625rem .75rem;border:1px solid var(--line);border-radius:.375rem;background:var(--card);color:var(--text);font:inherit}
button{width:100%;padding:.75rem;border:0;border-radius:.375rem;background:var(--accent);color:var(--accent-text);font:inherit;font-weight:600;cursor:pointer}
input:focus-visible,button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.alert{margin:0 0 1rem;padding:.75rem;border-radius:.375rem;background:var(--error-bg);color:var(--error-text)}
.muted{color:var(--muted)}
a{color:var(--accent)}
.after{margin:1rem 0 0;text-align:center}
.qr{text-align:center}
.qr img{width:100%;max-width:14rem;height:auto;border:1px solid var(--line)}
.secret{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:1.0625rem;letter-spacing:.05em}
.brand{margin:0 0 1rem;text-align:center;font-weight:600}
.brand img{max-width:100%;max-height:4rem}
.brand p{margin:.5rem 0 0}
`

const layout = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}{{with .Name}} - {{.}}{{end}}</title>
<style>{{.Style}}</style>
</head>
<body>
<main>
{{if or .Name .Logo}}<header class="brand">{{with .Logo}}<img src="{{.}}" alt="{{if not $.Name}}Logo{{end}}">{{end}}{{with .Name}}<p>{{.}}</p>{{end}}</header>
{{end}}{{template "content" .Data}}
</main>
</body>
</html>
`

// policy is the Content-Security-Policy of every page. There is no
// form-action: browsers apply it also to the redirect that follows a form, and
// signing in ends with a redirect to the application.
var policy = func() string {
	sum := sha256.Sum256([]byte(style))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'; base-uri 'none'"
}()

// Template is a page whose content the caller writes.
type Template struct {
	t *template.Template
}

// Parse returns a page. content defines the template "content", which gets the
// data that is passed to Render. It is parsed as html/template, so values are
// escaped for the place where they stand.
func Parse(content string) (*Template, error) {
	t, err := template.New("layout").Parse(layout)
	if err != nil {
		return nil, err
	}
	if _, err := t.Parse(content); err != nil {
		return nil, err
	}
	if t.Lookup("content") == nil {
		return nil, errors.New("page: the template defines no content")
	}
	return &Template{t: t}, nil
}

// MustParse is Parse for templates in the source code.
func MustParse(content string) *Template {
	t, err := Parse(content)
	if err != nil {
		panic(err)
	}
	return t
}

type frame struct {
	Title string
	// Name and Logo are the branding of the tenant, empty without one.
	Name  string
	Logo  template.URL
	Style template.CSS
	Data  any
}

// Render sends the page with the status. The page is rendered before anything
// is written, so an error in the template never sends half a page.
func (t *Template) Render(w http.ResponseWriter, status int, title string, data any) {
	t.render(w, status, title, data, false)
}

// RenderWithImages is Render for a page that shows images that are part of the
// page itself, as data URIs, such as a QR code.
func (t *Template) RenderWithImages(w http.ResponseWriter, status int, title string, data any) {
	t.render(w, status, title, data, true)
}

func (t *Template) render(w http.ResponseWriter, status int, title string, data any, images bool) {
	brand := brandOf(w)
	logo := logoURL(brand.Logo)
	var buf bytes.Buffer
	if err := t.t.Execute(&buf, frame{Title: title, Name: brand.Title, Logo: logo, Style: template.CSS(style), Data: data}); err != nil {
		Headers(w)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	Headers(w)
	if logo != "" || images {
		// The images are part of the page itself; nothing loads from elsewhere.
		w.Header().Set("Content-Security-Policy", policy+"; img-src data:")
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// Headers sets the headers of a page: nothing is cached, framed, sniffed or
// passed on in a Referer, only the style of the page may load, no browser
// feature is on, and no other origin may load it without CORS. There is no
// Cross-Origin-Opener-Policy: an application opens the sign-in pages in a popup
// and must keep its window.opener (see the package secheaders).
func Headers(w http.ResponseWriter) {
	h := w.Header()
	secheaders.Default(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

var errorPage = MustParse(`{{define "content"}}<h1>{{.Title}}</h1>
<p>{{.Message}}</p>{{end}}`)

// Error shows a page that says what went wrong. It never redirects, so it is
// what to show when a URL of the request cannot be trusted. The message must
// not repeat what the request sent.
func Error(w http.ResponseWriter, status int, title, message string) {
	errorPage.Render(w, status, title, struct{ Title, Message string }{title, message})
}

// SameOrigin reports whether a POST request comes from a page of Tugra. Browsers
// tell where a request comes from in Sec-Fetch-Site and Origin; a request that
// shows neither is refused. Because the pages send no Referer, browsers write
// "Origin: null" on a form of the same site, so Sec-Fetch-Site decides when it
// is there, and Origin only for browsers that do not send it. publicURL is
// TUGRA_PUBLIC_URL: the origin that users see, never read from the request.
func SameOrigin(r *http.Request, publicURL string) bool {
	site, origin := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin")
	if site != "" && site != "same-origin" {
		return false
	}
	if origin == "" || origin == "null" {
		return site == "same-origin"
	}
	want, ok := originOf(publicURL)
	return ok && origin == want
}

// originOf returns scheme and host of an absolute http or https URL.
func originOf(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	return u.Scheme + "://" + u.Host, true
}

// CSRF makes the token of a form. A token is a keyed hash of what the form is
// bound to, such as the pending sign-in request, so it needs no storage and
// works on every replica.
type CSRF struct {
	keys [][]byte
}

// NewCSRF returns a CSRF that signs with the first key and also accepts the
// tokens of the others, so that a form survives the rotation of the encryption
// key. Without a key it accepts nothing.
func NewCSRF(keys ...[]byte) CSRF { return CSRF{keys: keys} }

// Token returns the token for what a form of tenant is bound to.
func (c CSRF) Token(tenant, bound string) string {
	if len(c.keys) == 0 {
		return ""
	}
	return csrfToken(c.keys[0], tenant, bound)
}

// Valid reports whether token is the token of Token(tenant, bound) under any
// of the keys.
func (c CSRF) Valid(tenant, bound, token string) bool {
	// Compare the text, not the decoded bytes: the base64 decoder skips line
	// breaks, so a token with one in it would decode to the same bytes.
	for _, key := range c.keys {
		if hmac.Equal([]byte(token), []byte(csrfToken(key, tenant, bound))) {
			return true
		}
	}
	return false
}

func csrfToken(key []byte, tenant, bound string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("csrf\x00"))
	// A tenant id has no NUL, so ("a", "bc") stays apart from ("ab", "c").
	m.Write([]byte(tenant))
	m.Write([]byte{0})
	m.Write([]byte(bound))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
