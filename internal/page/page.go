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
	"slices"

	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/secheaders"
)

// style is the only style of the pages. The policy names its hash, so inline
// style is allowed for it and for nothing else. Sizes are relative, so the pages
// read well at 320 px and when the text is enlarged. The colors are the tokens
// of the panel (web/src/theme.css): a graphite ramp and one accent, the seal
// red. Text keeps a contrast of at least 4.5 to 1 and the edge of a field 3 to 1,
// in the light and the dark scheme. Only colors change on hover, in 120 ms.
const style = `
:root{color-scheme:light dark;--bg:#f7f7f6;--card:#fff;--hover:#f0f0ee;--text:#1c1c1a;--muted:#55554f;--hair:rgba(24,24,22,.1);--line:#8a8a86;--accent:#9b2c2f;--accent-text:#fff;--error-bg:#fdf0e6;--error-text:#8a3705;--error-edge:#b54708}
@media (prefers-color-scheme:dark){:root{--bg:#121212;--card:#191919;--hover:#222;--text:#ececea;--muted:#b0b0aa;--hair:rgba(240,240,236,.09);--line:#7b7b76;--accent:#e0706f;--accent-text:#1a0b0b;--error-bg:#3a2417;--error-text:#f6b184;--error-edge:#f08a4b}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem;background:var(--bg);color:var(--text);font:.875rem/1.4286 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased}
main{width:100%;max-width:26rem;background:var(--card);padding:2rem;border:1px solid var(--hair);border-radius:.75rem}
h1{margin:0 0 .5rem;font-size:1.5rem;line-height:2rem;font-weight:500}
h2{margin:1.5rem 0 .75rem;padding-top:1.5rem;border-top:1px solid var(--hair);font-size:.875rem;line-height:1.25rem;font-weight:500}
h1+h2{margin-top:1.5rem;padding-top:0;border-top:0}
form{margin:0 0 1rem}
p{margin:0 0 1rem;overflow-wrap:anywhere}
label{display:block;margin-bottom:.25rem;font-size:.8125rem;color:var(--muted)}
input[type=text],input[type=password],input[type=email]{display:block;width:100%;height:2.5rem;margin-bottom:1rem;padding:0 .75rem;border:1px solid var(--line);border-radius:.5rem;background:var(--card);color:var(--text);font:inherit}
button{display:block;width:100%;height:2.5rem;padding:0 1rem;border:1px solid var(--accent);border-radius:.5rem;background:var(--accent);color:var(--accent-text);font:inherit;font-weight:500;cursor:pointer;transition:filter .12s,background-color .12s,border-color .12s}
button:hover{filter:brightness(1.06)}
button.secondary{width:auto;height:2rem;border-color:var(--line);background:var(--card);color:var(--text);font-weight:400}
button.secondary:hover{background:var(--hover);filter:none}
form>button.secondary{width:100%;height:2.5rem}
input:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.social{display:block;width:100%;height:2.5rem;margin:0 0 .5rem;border:1px solid var(--line);border-radius:.5rem;background:var(--card);color:var(--text);line-height:calc(2.5rem - 2px);text-align:center;text-decoration:none;transition:background-color .12s}
.social:hover{background:var(--hover)}
.after-form{margin:0 0 .5rem;text-align:center}
.alert{margin:0 0 1rem;padding:.75rem;border-radius:.5rem;border-left:3px solid var(--error-edge);background:var(--error-bg);color:var(--error-text)}
.muted{color:var(--muted)}
a{color:var(--accent)}
ul{margin:0 0 1rem;padding:0;list-style:none}
li{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;padding:.75rem 0;border-bottom:1px solid var(--hair)}
li:last-child{border-bottom:0}
.after{margin:1rem 0 0;text-align:center}
.qr{text-align:center}
.qr img{width:100%;max-width:14rem;height:auto;border:1px solid var(--line);border-radius:.5rem}
.codes{list-style:none;padding:0;margin:1rem 0;display:grid;grid-template-columns:repeat(auto-fit,minmax(9rem,1fr));gap:.5rem}
.codes li{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9375rem;letter-spacing:.05em;padding:.4rem .6rem;border:1px solid var(--line);border-radius:.5rem}
.secret{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9375rem;letter-spacing:.05em}
.wordmark{margin:0 0 2rem;font-size:1.25rem;line-height:1.5rem;font-weight:500}
.brand{margin:0 0 2rem;font-weight:500}
.brand img{max-width:100%;max-height:4rem}
.brand p{margin:.5rem 0 0}
@media (max-width:30rem){main{padding:1.5rem}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
`

// wordmark is the one place where the name of the product is drawn: the text
// Tugra, with no mark. A logo of the product replaces this one definition (#190).
const wordmark = `{{define "wordmark"}}<div class="wordmark">Tugra</div>{{end}}`

const layout = wordmark + `<!doctype html>
<html lang="{{lang}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Title}}{{with .Name}} - {{.}}{{end}}</title>
<style>{{.Style}}</style>
</head>
<body>
<main>
{{if or .Name .Logo}}<header class="brand">{{with .Logo}}<img src="{{.}}" alt="{{if not $.Name}}{{t "page.logo_alt"}}{{end}}">{{end}}{{with .Name}}<p>{{.}}</p>{{end}}</header>
{{else}}{{template "wordmark"}}
{{end}}{{template "content" .Data}}
</main>{{.Script}}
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
	// t holds the page once per language: the functions t and lang of a
	// template are those of its language.
	t map[string]*template.Template
}

// Parse returns a page. content defines the template "content", which gets the
// data that is passed to Render. It is parsed as html/template, so values are
// escaped for the place where they stand. The text of a page comes from the
// catalogs of the package i18n: {{t "common.continue"}}, {{t "account.linked_on" "date" .Linked}} or
// {{t .Message}} for an i18n.Msg.
func Parse(content string) (*Template, error) {
	out := &Template{t: map[string]*template.Template{}}
	for _, locale := range i18n.Supported() {
		t, err := template.New("layout").Funcs(funcs(locale)).Parse(layout)
		if err != nil {
			return nil, err
		}
		if _, err := t.Parse(content); err != nil {
			return nil, err
		}
		if t.Lookup("content") == nil {
			return nil, errors.New("page: the template defines no content")
		}
		out.t[locale] = t
	}
	return out, nil
}

func funcs(locale string) template.FuncMap {
	return template.FuncMap{
		"lang": func() string { return locale },
		"t": func(message any, args ...any) string {
			switch m := message.(type) {
			case string:
				return i18n.Text(locale, i18n.M(m, args...))
			case i18n.Msg:
				return i18n.Text(locale, append(slices.Clip(m), args...))
			}
			return ""
		},
	}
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
	// Script is the script of a passkey page, empty for any other.
	Script template.HTML
	Data   any
}

// Render sends the page with the status. The page is rendered before anything
// is written, so an error in the template never sends half a page.
func (t *Template) Render(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, false, false)
}

// RenderWithImages is Render for a page that shows images that are part of the
// page itself, as data URIs, such as a QR code.
func (t *Template) RenderWithImages(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, true, false)
}

// RenderWithPasskeyScript is Render for a page that makes or uses a passkey.
// The page has the script of PasskeyScript, and only it may run: the policy
// names its hash. The browser feature is turned on for this page alone.
func (t *Template) RenderWithPasskeyScript(w http.ResponseWriter, status int, title i18n.Msg, data any) {
	t.render(w, status, title, data, false, true)
}

func (t *Template) render(w http.ResponseWriter, status int, title i18n.Msg, data any, images, passkeys bool) {
	brand := brandOf(w)
	logo := logoURL(brand.Logo)
	locale := localeOf(w, brand)
	var buf bytes.Buffer
	var script template.HTML
	if passkeys {
		script = passkeyScriptTag
	}
	if err := t.t[locale].Execute(&buf, frame{Title: i18n.Text(locale, title), Name: brand.Title, Logo: logo, Style: template.CSS(style), Script: script, Data: data}); err != nil {
		Headers(w)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	Headers(w)
	csp := policy
	if logo != "" || images {
		// The images are part of the page itself; nothing loads from elsewhere.
		csp += "; img-src data:"
	}
	if passkeys {
		csp += "; script-src '" + passkeyScriptHash + "'"
		secheaders.AllowPasskeys(w.Header())
	}
	w.Header().Set("Content-Security-Policy", csp)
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

var errorPage = MustParse(`{{define "content"}}<h1>{{t .Title}}</h1>
<p>{{t .Message}}</p>{{end}}`)

// Error shows a page that says what went wrong. It never redirects, so it is
// what to show when a URL of the request cannot be trusted. The message must
// not repeat what the request sent.
func Error(w http.ResponseWriter, status int, title, message i18n.Msg) {
	errorPage.Render(w, status, title, struct{ Title, Message i18n.Msg }{title, message})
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
