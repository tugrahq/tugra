package sso

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Cookie names. The prefix makes a browser refuse the cookie unless it is
// Secure. A deployment on plain HTTP at a loopback address cannot set a Secure
// cookie in every browser, so it uses the name without the prefix.
const (
	secureName = "__Secure-tugra_sso"
	plainName  = "tugra_sso"
)

// tokenLength is the length of a token as the cookie holds it: 32 random bytes
// in unpadded base64url.
const tokenLength = 43

// Cookies sets, reads and clears the cookie of a browser session. Its
// attributes come from the public URL of Tugra and never from a request.
type Cookies struct {
	secure bool
	prefix string // path of the public URL, without a trailing slash
}

// NewCookies returns the cookies for the public URL, which is
// TUGRA_PUBLIC_URL. The cookie is Secure unless the URL is plain HTTP at a
// loopback address, which is for development.
func NewCookies(publicURL string) (Cookies, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return Cookies{}, errBadURL
	}
	return Cookies{
		secure: u.Scheme == "https" || !loopback(u.Hostname()),
		prefix: strings.TrimRight(u.EscapedPath(), "/"),
	}, nil
}

func loopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Name is the name of the cookie.
func (c Cookies) Name() string {
	if c.secure {
		return secureName
	}
	return plainName
}

// Path is the path the cookie is limited to: the issuer path of the tenant, so
// the browser never sends it to another tenant.
func (c Cookies) Path(tenant string) string {
	return c.prefix + "/t/" + url.PathEscape(tenant)
}

// Set sends the cookie. It lasts for lifetime, which is the longest lifetime
// of the session: the server decides when the session ends.
func (c Cookies) Set(w http.ResponseWriter, tenant, token string, lifetime time.Duration) {
	http.SetCookie(w, c.cookie(tenant, token, int(lifetime.Seconds())))
}

// Clear tells the browser to forget the cookie.
func (c Cookies) Clear(w http.ResponseWriter, tenant string) {
	http.SetCookie(w, c.cookie(tenant, "", -1))
}

func (c Cookies) cookie(tenant, value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: c.Name(), Value: value, Path: c.Path(tenant), MaxAge: maxAge,
		HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteLaxMode,
	}
}

// Binding is the cookie that ties a sign-in at a custom login page to the
// browser that started it. It has the attributes of the session cookie and its
// own name, one for each sign-in that waits, and lasts for lifetime. A lifetime
// that is not positive tells the browser to forget it.
func (c Cookies) Binding(tenant, id, value string, lifetime time.Duration) *http.Cookie {
	maxAge := int(lifetime.Seconds())
	if maxAge <= 0 {
		maxAge = -1
	}
	cookie := c.cookie(tenant, value, maxAge)
	cookie.Name = c.BindingName(id)
	return cookie
}

// BindingName is the name of the binding cookie of the sign-in id.
func (c Cookies) BindingName(id string) string {
	name := plainName
	if c.secure {
		name = secureName
	}
	return strings.TrimSuffix(name, "sso") + "login_" + id
}

// Link is the cookie that holds the token of a link of an email while the page
// at path below the issuer of the tenant is shown. It has the attributes of the
// session cookie, its own name, and is sent to that page only.
func (c Cookies) Link(tenant, name, path, value string, maxAge int) *http.Cookie {
	cookie := c.cookie(tenant, value, maxAge)
	cookie.Name = strings.TrimSuffix(c.Name(), "sso") + "link_" + name
	cookie.Path += path
	return cookie
}

// Token returns the token in the request, or an empty string if there is none
// or it cannot be one of ours.
func (c Cookies) Token(r *http.Request) string {
	cookie, err := r.Cookie(c.Name())
	if err != nil || !validToken(cookie.Value) {
		return ""
	}
	return cookie.Value
}

// validToken reports whether v has the exact form that newToken makes, so that
// nothing else reaches the database.
func validToken(v string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return err == nil && len(v) == tokenLength && len(raw) == 32
}

// Secure reports whether cookies are Secure: always, except for plain HTTP at a
// loopback address.
func (c Cookies) Secure() bool { return c.secure }

// PathPrefix is the path of the public URL without a trailing slash, empty if
// Tugra is served at the root of its host.
func (c Cookies) PathPrefix() string { return c.prefix }
