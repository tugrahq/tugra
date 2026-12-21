// Package maillink handles the links of emails that hold a one-time token. The
// token must not stay in the address bar, the history or a log while a page is
// shown, so opening the link moves it into a cookie of that page and redirects
// to the address without it. Opening a link uses nothing up: mail scanners open
// links too. The page asks for a POST, which consumes the token.
package maillink

import (
	"net/http"
	"net/url"
	"time"

	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/sso"
)

const (
	// parameter holds the token in the link.
	parameter = "token"
	// lifetime is how long the browser keeps the token for the page. The link
	// can be opened again after that.
	lifetime = 15 * time.Minute
)

// Links are the links to one page of every tenant.
type Links struct {
	cookies sso.Cookies
	// name tells the cookie apart from the ones of other pages.
	name, path string
}

// New returns the links to the page at path below the issuer of a tenant, for
// the public URL, which is TUGRA_PUBLIC_URL. name is part of the cookie name.
func New(publicURL, name, path string) (Links, error) {
	cookies, err := sso.NewCookies(publicURL)
	if err != nil {
		return Links{}, err
	}
	return Links{cookies: cookies, name: name, path: path}, nil
}

// Target returns the path and the query of the link of a message, both relative
// to the public URL.
func (l Links) Target(tenant, token string) (string, url.Values) {
	return "/t/" + tenant + l.path, url.Values{parameter: {token}}
}

// Moved answers a request whose address holds a token: it keeps the token in a
// cookie and redirects to the page without it. It returns false, and writes
// nothing, for a request without a token.
func (l Links) Moved(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) bool {
	query := r.URL.Query()
	if !query.Has(parameter) {
		return false
	}
	if token := query.Get(parameter); onetime.WellFormed(token) {
		http.SetCookie(w, l.cookie(tenant, token, int(lifetime.Seconds())))
	} else {
		l.Forget(w, tenant)
	}
	page.Headers(w)
	http.Redirect(w, r, issuerURL+l.path, http.StatusSeeOther)
	return true
}

// Token returns the token that Moved kept, or an empty string.
func (l Links) Token(r *http.Request, tenant string) string {
	c, err := r.Cookie(l.cookie(tenant, "", 0).Name)
	if err != nil || !onetime.WellFormed(c.Value) {
		return ""
	}
	return c.Value
}

// Forget tells the browser to drop the token.
func (l Links) Forget(w http.ResponseWriter, tenant string) {
	http.SetCookie(w, l.cookie(tenant, "", -1))
}

func (l Links) cookie(tenant, value string, maxAge int) *http.Cookie {
	// Lax, as the session cookie: the redirect follows a click in a mail client.
	return l.cookies.Link(tenant, l.name, l.path, value, maxAge)
}
