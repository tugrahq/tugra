package i18n

import (
	"context"
	"net/http"
)

// CookieName is the cookie that keeps the language of a browser. It is not
// secret, and the panel writes it too, so scripts may read it.
const CookieName = "tugra_lang"

// ParamName is the parameter of an authorization request, and of a built-in
// page, that asks for a language.
const ParamName = "ui_locales"

// FromRequest returns the language that a request asks for, in this order:
// ui_locales in the query, the language cookie, Accept-Language. It returns ""
// if the request asks for none that has a catalog; the caller then takes the
// default of the tenant.
func FromRequest(r *http.Request) string {
	if l := MatchUILocales(r.URL.Query().Get(ParamName)); l != "" {
		return l
	}
	if c, err := r.Cookie(CookieName); err == nil && Valid(c.Value) {
		return c.Value
	}
	return MatchAcceptLanguage(r.Header.Get("Accept-Language"))
}

// SetCookie keeps the language for the next pages. secure is true when the
// service is reached over https.
func SetCookie(w http.ResponseWriter, locale string, secure bool) {
	if !Valid(locale) {
		return
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // a language preference, not a secret
		Name: CookieName, Value: locale, Path: "/", MaxAge: 365 * 24 * 60 * 60, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

type contextKey struct{}

// WithLocale returns a context that holds the language that a browser asked
// for. An empty locale changes nothing.
func WithLocale(ctx context.Context, locale string) context.Context {
	if locale == "" {
		return ctx
	}
	return context.WithValue(ctx, contextKey{}, locale)
}

// LocaleOf returns the language of WithLocale, or "".
func LocaleOf(ctx context.Context) string {
	l, _ := ctx.Value(contextKey{}).(string)
	return l
}
