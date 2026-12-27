package directory

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/i18n"
)

// Limits of the branding. The database checks the lengths too.
const (
	maxPageTitle = 100 // characters
	// maxLogoBytes is the size of the image itself. As a data URI it fits in a
	// request of the management API.
	maxLogoBytes = 32 << 10
	maxLogoSide  = 1024 // pixels
)

// Branding is what the built-in pages of a tenant show. Both are optional.
type Branding struct {
	// PageTitle is shown on the pages and in the title of the browser tab.
	PageTitle string
	// Logo is a data URI of a PNG or JPEG image, so the pages load nothing from
	// other hosts. SVG is not accepted, as it can carry scripts.
	Logo string
	// DefaultLocale is the language of the pages and emails for someone who
	// asks for no language that there is. It is en for a new tenant. Empty is
	// only valid when settings are replaced: the current value then stays.
	DefaultLocale string
}

func validateBranding(b Branding) error {
	t := b.PageTitle
	if !utf8.ValidString(t) || utf8.RuneCountInString(t) > maxPageTitle || strings.ContainsFunc(t, unicode.IsControl) || strings.TrimSpace(t) != t {
		return fmt.Errorf("%w: page_title is at most %d characters without control characters and without spaces around it", ErrInvalid, maxPageTitle)
	}
	if b.DefaultLocale != "" && !i18n.Valid(b.DefaultLocale) {
		return fmt.Errorf("%w: default_locale is one of %s", ErrInvalid, strings.Join(i18n.Supported(), ", "))
	}
	return validateLogo(b.Logo)
}

// validateLogo accepts nothing or a base64 data URI of a PNG or JPEG image. The
// content has to be what the URI says it is. The errors do not repeat the value.
func validateLogo(logo string) error {
	if logo == "" {
		return nil
	}
	decodeConfig, decode := png.DecodeConfig, png.Decode
	data, ok := strings.CutPrefix(logo, "data:image/png;base64,")
	if !ok {
		decodeConfig, decode = jpeg.DecodeConfig, jpeg.Decode
		data, ok = strings.CutPrefix(logo, "data:image/jpeg;base64,")
	}
	bad := fmt.Errorf("%w: logo is a data URI of a PNG or JPEG image (data:image/png;base64,... or data:image/jpeg;base64,...)", ErrInvalid)
	// The decoder skips line breaks, so they are refused here.
	if !ok || strings.ContainsAny(data, "\r\n") {
		return bad
	}
	tooLarge := fmt.Errorf("%w: logo is an image of at most %d bytes and %d by %d pixels", ErrInvalid, maxLogoBytes, maxLogoSide, maxLogoSide)
	if len(data) > base64.StdEncoding.EncodedLen(maxLogoBytes) {
		return tooLarge
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil {
		return bad
	}
	if len(raw) > maxLogoBytes {
		return tooLarge
	}
	// The size is checked before the pixels are decoded.
	return checkImage(raw, decodeConfig, decode, bad, tooLarge)
}

func checkImage(raw []byte, decodeConfig func(io.Reader) (image.Config, error), decode func(io.Reader) (image.Image, error), bad, tooLarge error) error {
	config, err := decodeConfig(bytes.NewReader(raw))
	if err != nil {
		return bad
	}
	if config.Width > maxLogoSide || config.Height > maxLogoSide {
		return tooLarge
	}
	if _, err := decode(bytes.NewReader(raw)); err != nil {
		return bad
	}
	return nil
}

// GetBranding returns the branding of a tenant.
func GetBranding(ctx context.Context, pool *pgxpool.Pool, tenantID string) (Branding, error) {
	row, err := dbgen.New(pool).TenantBranding(ctx, tenantID)
	if err != nil {
		return Branding{}, translate(err)
	}
	return Branding{PageTitle: row.PageTitle, Logo: row.Logo, DefaultLocale: row.DefaultLocale}, nil
}
