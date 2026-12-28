package directory

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Scopes a client may be allowed to request.
const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeEmail         = "email"
	ScopePhone         = "phone"
	ScopeOfflineAccess = "offline_access"
)

// Scopes are the scopes Tugra knows. A client lists the ones it may request.
var Scopes = []string{ScopeEmail, ScopeOfflineAccess, ScopeOpenID, ScopePhone, ScopeProfile}

const (
	// maxURIs bounds each list of redirect URIs of a client.
	maxURIs = 20
	// maxURI bounds the length of one URI. Longer ones are not useful and make
	// a client record easy to inflate.
	maxURI = 2048
)

// ValidateRedirectURI checks a redirect URI, a post-logout redirect URI or a
// login URL, following RFC 8252 and the OAuth security best practice: an
// absolute https URI, or http for a loopback host; no fragment, user
// information or wildcard. It accepts printable ASCII only, because URIs are
// compared as plain strings and look-alike characters would defeat that.
func ValidateRedirectURI(raw string) error {
	if raw == "" || len(raw) > maxURI {
		return fmt.Errorf("a URI has 1 to %d characters", maxURI)
	}
	for _, r := range raw {
		if r <= ' ' || r > '~' || r == '\\' {
			return fmt.Errorf("%q has a space, a control character, a backslash or a character outside ASCII", clip(raw))
		}
	}
	switch {
	case strings.Contains(raw, "#"):
		return fmt.Errorf("%q has a fragment", clip(raw))
	case strings.Contains(raw, "*"):
		return fmt.Errorf("%q has a wildcard", clip(raw))
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%q is not a URI", clip(raw))
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%q has an invalid port", clip(raw))
		}
	}
	httpsURI := strings.HasPrefix(raw, "https://")
	httpURI := strings.HasPrefix(raw, "http://")
	switch {
	case !httpsURI && !httpURI:
		return fmt.Errorf("%q must start with https:// (or http:// for a loopback host)", clip(raw))
	case u.Hostname() == "" || u.User != nil || u.Opaque != "":
		return fmt.Errorf("%q needs a host and no user information", clip(raw))
	case httpURI && !loopback(u.Hostname()):
		return fmt.Errorf("%q uses http, which is allowed only for localhost, 127.0.0.1 and [::1]", clip(raw))
	}
	return nil
}

// clip keeps a rejected value from filling an error message.
func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// RedirectURIAllowed reports whether requested is one of the registered URIs.
// The comparison is exact, except that a loopback URI matches whatever port
// the client picks (RFC 8252, section 7.3). The requested URI must be valid
// too, so nothing but a registered URI can ever match.
func RedirectURIAllowed(registered []string, requested string) bool {
	if ValidateRedirectURI(requested) != nil {
		return false
	}
	if slices.Contains(registered, requested) {
		return true
	}
	want, err := url.Parse(requested)
	if err != nil || want.Scheme != "http" {
		return false
	}
	return slices.ContainsFunc(registered, func(r string) bool {
		have, err := url.Parse(r)
		return err == nil && have.Scheme == "http" &&
			have.Hostname() == want.Hostname() && have.EscapedPath() == want.EscapedPath() && have.RawQuery == want.RawQuery
	})
}

// RequiresPKCE reports whether the authorization code grant of the client needs
// a PKCE code challenge. A public client cannot keep a secret, so it always does.
func (c Client) RequiresPKCE() bool { return c.Public }

// HasOpenIDSettings reports whether any setting for OpenID Connect is in use.
func (c Client) HasOpenIDSettings() bool {
	return len(c.RedirectURIs) > 0 || len(c.PostLogoutRedirectURIs) > 0 || len(c.Scopes) > 0 || c.LoginURL != "" || c.BackchannelLogoutURI != "" || c.RequireConsent
}

// uriList sorts and de-duplicates a list of URIs and checks each one.
func uriList(name string, list []string) ([]string, error) {
	list = slices.Compact(slices.Sorted(slices.Values(list)))
	if list == nil {
		list = []string{}
	}
	if len(list) > maxURIs {
		return nil, fmt.Errorf("%w: %s has more than %d entries", ErrInvalid, name, maxURIs)
	}
	for _, u := range list {
		if err := ValidateRedirectURI(u); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalid, name, err)
		}
	}
	return list, nil
}

// normalizeOpenID checks and normalizes the settings for OpenID Connect.
func (c Client) normalizeOpenID() (Client, error) {
	var err error
	if c.RedirectURIs, err = uriList("redirect_uris", c.RedirectURIs); err != nil {
		return c, err
	}
	if c.PostLogoutRedirectURIs, err = uriList("post_logout_redirect_uris", c.PostLogoutRedirectURIs); err != nil {
		return c, err
	}
	c.Scopes = slices.Compact(slices.Sorted(slices.Values(c.Scopes)))
	if c.Scopes == nil {
		c.Scopes = []string{}
	}
	for _, s := range c.Scopes {
		if !slices.Contains(Scopes, s) {
			return c, fmt.Errorf("%w: unknown scope %q: use %s", ErrInvalid, clip(s), strings.Join(Scopes, ", "))
		}
	}
	if len(c.Scopes) > 0 && !slices.Contains(c.Scopes, ScopeOpenID) {
		return c, fmt.Errorf("%w: scopes must include openid", ErrInvalid)
	}
	if slices.Contains(c.Scopes, ScopeOfflineAccess) && !slices.Contains(c.Grants, GrantRefreshToken) {
		return c, fmt.Errorf("%w: offline_access needs the refresh_token grant", ErrInvalid)
	}
	if c.HasOpenIDSettings() && !slices.Contains(c.Grants, GrantAuthorizationCode) {
		return c, fmt.Errorf("%w: redirect_uris, post_logout_redirect_uris, scopes, login_url and backchannel_logout_uri need the authorization_code grant", ErrInvalid)
	}
	if c.BackchannelLogoutURI != "" {
		if err := ValidateRedirectURI(c.BackchannelLogoutURI); err != nil {
			return c, fmt.Errorf("%w: backchannel_logout_uri: %v", ErrInvalid, err)
		}
	} else if c.BackchannelLogoutSessionRequired {
		return c, fmt.Errorf("%w: backchannel_logout_session_required needs backchannel_logout_uri", ErrInvalid)
	}
	if c.RequireConsent {
		if !slices.Contains(c.Grants, GrantAuthorizationCode) {
			return c, fmt.Errorf("%w: require_consent needs the authorization_code grant", ErrInvalid)
		}
		// The direct API takes the password of the user from the client, so
		// there is no page on which the user could agree.
		if slices.Contains(c.Grants, GrantDirectSignIn) {
			return c, fmt.Errorf("%w: require_consent cannot be used with the direct_sign_in grant", ErrInvalid)
		}
	}
	if (c.LoginURL == "") != (c.LoginClient == "") {
		return c, fmt.Errorf("%w: login_url and login_client are set together", ErrInvalid)
	}
	if c.LoginURL != "" {
		if err := ValidateRedirectURI(c.LoginURL); err != nil {
			return c, fmt.Errorf("%w: login_url: %v", ErrInvalid, err)
		}
		if !roleID.MatchString(c.LoginClient) || c.LoginClient == c.ID {
			return c, fmt.Errorf("%w: login_client %q is not the id of another client", ErrInvalid, clip(c.LoginClient))
		}
	}
	return c, nil
}

// HasPublicCodeClients reports whether the tenant has an enabled public client
// that may use the authorization code grant.
func HasPublicCodeClients(ctx context.Context, pool *pgxpool.Pool, tenantID string) (bool, error) {
	return dbgen.New(pool).HasPublicCodeClients(ctx, tenantID)
}
