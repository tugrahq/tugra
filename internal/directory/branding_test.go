package directory

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
)

func dataURI(mime string, b []byte) string {
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)
}

func testImage(t testing.TB, format string, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	img.Set(0, 0, color.White)
	var buf bytes.Buffer
	var err error
	switch format {
	case "png":
		err = png.Encode(&buf, img)
	case "jpeg":
		err = jpeg.Encode(&buf, img, nil)
	case "gif":
		err = gif.Encode(&buf, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBrandingLimits(t *testing.T) {
	pngImage := testImage(t, "png", 8, 8)
	good := dataURI("image/png", pngImage)
	for name, b := range map[string]Branding{
		"nothing":          {},
		"title":            {PageTitle: "Acme Inc"},
		"title with html":  {PageTitle: `<script>alert(1)</script>`},
		"longest title":    {PageTitle: strings.Repeat("ü", 100)},
		"png":              {Logo: good},
		"jpeg":             {Logo: dataURI("image/jpeg", testImage(t, "jpeg", 8, 8))},
		"largest width":    {Logo: dataURI("image/png", testImage(t, "png", 1024, 1))},
		"largest file":     {Logo: dataURI("image/png", append(bytes.Clone(pngImage), make([]byte, 32<<10-len(pngImage))...))},
		"title and a logo": {PageTitle: "Acme", Logo: good},
	} {
		s := DefaultSettings
		s.Branding = b
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	encoded := base64.StdEncoding.EncodeToString(pngImage)
	for name, b := range map[string]Branding{
		"title too long":   {PageTitle: strings.Repeat("a", 101)},
		"title with break": {PageTitle: "Acme\nInc"},
		"title with NUL":   {PageTitle: "Acme\x00"},
		"title not text":   {PageTitle: "Acme\xff"},
		"title of spaces":  {PageTitle: "   "},
		"title padded":     {PageTitle: " Acme"},
		"https URL":        {Logo: "https://example.com/logo.png"},
		"svg":              {Logo: dataURI("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`))},
		"gif":              {Logo: dataURI("image/gif", testImage(t, "gif", 8, 8))},
		"gif as png":       {Logo: dataURI("image/png", testImage(t, "gif", 8, 8))},
		"jpeg as png":      {Logo: dataURI("image/png", testImage(t, "jpeg", 8, 8))},
		"svg as png":       {Logo: dataURI("image/png", []byte(`<svg/>`))},
		"cut off":          {Logo: dataURI("image/png", pngImage[:len(pngImage)/2])},
		"no data":          {Logo: "data:image/png;base64,"},
		"not base64":       {Logo: "data:image/png;base64,!!!!"},
		"line break":       {Logo: "data:image/png;base64," + encoded[:8] + "\n" + encoded[8:]},
		"parameter":        {Logo: "data:image/png;charset=x;base64," + encoded},
		"upper case":       {Logo: "data:image/PNG;base64," + encoded},
		"markup after":     {Logo: good + `"><script>`},
		"too wide":         {Logo: dataURI("image/png", testImage(t, "png", 1025, 1))},
		"too high":         {Logo: dataURI("image/png", testImage(t, "png", 1, 1025))},
		"too large":        {Logo: dataURI("image/png", append(bytes.Clone(pngImage), make([]byte, 32<<10-len(pngImage)+1)...))},
	} {
		s := DefaultSettings
		s.Branding = b
		err := s.Validate()
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		} else if len(err.Error()) > 300 {
			t.Errorf("%s: the message repeats the value: %d characters", name, len(err.Error()))
		}
	}
}

func TestBrandingIsStoredPerTenant(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if err := CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	want := Branding{PageTitle: "Acme Inc", Logo: dataURI("image/png", testImage(t, "png", 8, 8)), DefaultLocale: i18n.Default}
	s := DefaultSettings
	s.Branding = want
	if err := UpdateSettings(ctx, pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if got, err := GetSettings(ctx, pool, "acme"); err != nil || got.Branding != want {
		t.Errorf("%v %v", got.Branding, err)
	}
	if got, err := GetBranding(ctx, pool, "acme"); err != nil || got != want {
		t.Errorf("%v %v", got, err)
	}
	if got, err := GetBranding(ctx, pool, "globex"); err != nil || got != (Branding{DefaultLocale: i18n.Default}) {
		t.Errorf("%v %v", got, err)
	}
	if _, err := GetBranding(ctx, pool, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
}

// FuzzLogo checks that nothing but a base64 data URI of an image is accepted.
func FuzzLogo(f *testing.F) {
	f.Add(dataURI("image/png", testImage(f, "png", 2, 2)))
	f.Add(dataURI("image/jpeg", testImage(f, "jpeg", 2, 2)))
	f.Add("data:image/svg+xml;base64,PHN2Zy8+")
	f.Add("data:image/png;base64,iVBORw0KGgo=")
	f.Fuzz(func(t *testing.T, logo string) {
		s := DefaultSettings
		s.Logo = logo
		if s.Validate() != nil || logo == "" {
			return
		}
		rest, ok := strings.CutPrefix(logo, "data:image/png;base64,")
		if !ok {
			rest, ok = strings.CutPrefix(logo, "data:image/jpeg;base64,")
		}
		if !ok || strings.Trim(rest, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") != "" {
			t.Errorf("accepted %q", logo)
		}
	})
}
