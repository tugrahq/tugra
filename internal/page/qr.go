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
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", false
	}
	size := code.Size + 2*quietZone
	var svg strings.Builder
	svg.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ` + strconv.Itoa(size) + ` ` + strconv.Itoa(size) + `" shape-rendering="crispEdges">`)
	svg.WriteString(`<rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="`)
	for y := range code.Size {
		for x := range code.Size {
			if code.Black(x, y) {
				svg.WriteString("M" + strconv.Itoa(x+quietZone) + " " + strconv.Itoa(y+quietZone) + "h1v1h-1z")
			}
		}
	}
	svg.WriteString(`"/></svg>`)
	return template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg.String()))), true //nolint:gosec // base64 of what is made above
}
