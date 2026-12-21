package page

import (
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"
)

// Brand is what a tenant puts on its pages. Both values are optional.
type Brand struct {
	// Title is shown above the content and in the title of the browser tab.
	Title string
	// Logo is a base64 data URI of a PNG or JPEG image. Anything else is not
	// rendered.
	Logo string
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

func brandOf(w http.ResponseWriter) Brand {
	if b, ok := w.(brandedWriter); ok {
		return b.load()
	}
	return Brand{}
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
