package page

import (
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"

	"github.com/tugrahq/tugra/internal/i18n"
)

// Brand is what a tenant puts on its pages. Both values are optional.
type Brand struct {
	// Title is shown above the content and in the title of the browser tab.
	Title string
	// Logo is a base64 data URI of a PNG or JPEG image. Anything else is not
	// rendered.
	Logo string
	// DefaultLocale is the language of the pages when the browser asks for
	// none that there is, "" for English.
	DefaultLocale string
}

type brandedWriter struct {
	http.ResponseWriter
	load func() Brand
}

// Unwrap is for http.ResponseController.
func (b brandedWriter) Unwrap() http.ResponseWriter { return b.ResponseWriter }

// Branded returns a writer whose pages carry the branding that load returns. It
// calls load only when a page is rendered, not for a redirect.
func Branded(w http.ResponseWriter, load func() Brand) http.ResponseWriter {
	return brandedWriter{ResponseWriter: w, load: load}
}

type localizedWriter struct {
	http.ResponseWriter
	locale string
}

// Unwrap is for http.ResponseController.
func (l localizedWriter) Unwrap() http.ResponseWriter { return l.ResponseWriter }

// Localized returns a writer and a request for pages in the language that the
// request asks for (see i18n.FromRequest). The context of the request holds
// that language. With ui_locales in the query, the language is kept in a
// cookie for the pages that follow. secure is true over https.
func Localized(w http.ResponseWriter, r *http.Request, secure bool) (http.ResponseWriter, *http.Request) {
	locale := i18n.FromRequest(r)
	if l := i18n.MatchUILocales(r.URL.Query().Get(i18n.ParamName)); l != "" {
		i18n.SetCookie(w, l, secure)
	}
	return localizedWriter{ResponseWriter: w, locale: locale}, r.WithContext(i18n.WithLocale(r.Context(), locale))
}

// SetUILocales is for the parameters of a POST: it gives the writer and the
// request the language of an ui_locales value, if there is one in the catalogs.
func SetUILocales(w http.ResponseWriter, r *http.Request, value string, secure bool) (http.ResponseWriter, *http.Request) {
	locale := i18n.MatchUILocales(value)
	if locale == "" {
		return w, r
	}
	i18n.SetCookie(w, locale, secure)
	return localizedWriter{ResponseWriter: w, locale: locale}, r.WithContext(i18n.WithLocale(r.Context(), locale))
}

// find returns the first writer of type T among w and those that it wraps.
func find[T http.ResponseWriter](w http.ResponseWriter) (T, bool) {
	for {
		if found, ok := w.(T); ok {
			return found, true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			var zero T
			return zero, false
		}
		w = u.Unwrap()
	}
}

func brandOf(w http.ResponseWriter) Brand {
	if b, ok := find[brandedWriter](w); ok {
		return b.load()
	}
	return Brand{}
}

// localeOf is the language of a page: what the browser asked for, else the
// default of the tenant, else English.
func localeOf(w http.ResponseWriter, brand Brand) string {
	if l, ok := find[localizedWriter](w); ok && l.locale != "" {
		return l.locale
	}
	if i18n.Valid(brand.DefaultLocale) {
		return brand.DefaultLocale
	}
	return i18n.Default
}

// logoURL marks a logo as safe for the src of an image. html/template refuses
// data URIs otherwise, so only the two image types with nothing but base64 after
// them pass, whatever was stored.
func logoURL(logo string) template.URL {
	data, ok := strings.CutPrefix(logo, "data:image/png;base64,")
	if !ok {
		data, ok = strings.CutPrefix(logo, "data:image/jpeg;base64,")
	}
	if !ok || data == "" {
		return ""
	}
	if _, err := base64.StdEncoding.DecodeString(data); err != nil {
		return ""
	}
	return template.URL(logo) //nolint:gosec // checked above
}
