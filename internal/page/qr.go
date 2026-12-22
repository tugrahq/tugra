package page

import (
	"encoding/base64"
	"html/template"
	"strconv"
	"strings"

	"rsc.io/qr"
)

// quietZone is the empty border of a QR code, in modules. The standard asks for
// four.
const quietZone = 4

// QR returns the QR code of text as a data URI of an SVG image, for the src of
// an img element, and false if the text is too long for a code. The code is
// made here, so the text, which may be a secret, goes nowhere. Pages that show
// it have to be rendered with Template.RenderWithImages. Browsers run no script
// of an SVG that is loaded as an image.
func QR(text string) (template.URL, bool) {
	size, path, ok := QRPath(text)
	if !ok {
		return "", false
	}
	s := strconv.Itoa(size)
	svg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ` + s + ` ` + s + `" shape-rendering="crispEdges">` +
		`<rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="` + path + `"/></svg>`
	return template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg))), true //nolint:gosec // base64 of what is made above
}

// QRPath returns the QR code of text as the path data of an SVG: each dark
// module is a square of one unit, and the code, with its quiet zone, is size
// units wide and high. An application that draws it itself needs no image. It
// returns false if the text is too long for a code.
func QRPath(text string) (size int, path string, ok bool) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return 0, "", false
	}
	var d strings.Builder
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				d.WriteString("M" + strconv.Itoa(x+quietZone) + " " + strconv.Itoa(y+quietZone) + "h1v1h-1z")
			}
		}
	}
	return code.Size + 2*quietZone, d.String(), true
}
