package page

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"

	"github.com/tugrahq/tugra/internal/i18n"
)

// AutoSubmitScript is the script of the page that posts a form to another
// application. The form has the id post-form. Without script, or if it does
// not run, the person presses the button.
const AutoSubmitScript = `document.getElementById("post-form").submit();`

var autoSubmitHash = func() string {
	sum := sha256.Sum256([]byte(AutoSubmitScript))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}()

var autoSubmitTag = template.HTML("<script>" + AutoSubmitScript + "</script>")

// RenderAutoPost is Render for a page whose form goes to an address of another
// origin: the policy lets forms go to that origin only (form-action), and only
// the script AutoSubmitScript run. formURL is the address of the form; if it
// has no host, the page is not rendered and false is returned.
func (t *Template) RenderAutoPost(w http.ResponseWriter, status int, title i18n.Msg, data any, formURL string) bool {
	u, err := url.Parse(formURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	brand := brandOf(w)
	logo := logoURL(brand.Logo)
	locale := localeOf(w, brand)
	var buf bytes.Buffer
	if err := t.t[locale].Execute(&buf, frame{Title: i18n.Text(locale, title), Name: brand.Title, Logo: logo, Style: template.CSS(style), Script: autoSubmitTag, Data: data}); err != nil {
		Headers(w)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return true
	}
	Headers(w)
	csp := policy + "; script-src '" + autoSubmitHash + "'; form-action " + u.Scheme + "://" + u.Host
	if logo != "" {
		csp += "; img-src data:"
	}
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
	return true
}
