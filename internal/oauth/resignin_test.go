package oauth_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// signInAgainOnPage signs the user in on the built-in page of a browser that
// holds the cookie, and returns the new cookie.
func (f *authFixture) signInAgainOnPage(t *testing.T, cookie *http.Cookie, u directory.User) *http.Cookie {
	t.Helper()
	page := f.get(t, "acme", valid("prompt", "login"), withCookie(cookie)).location(t)
	req, _ := http.NewRequest(http.MethodGet, f.url+page.Path+"?"+page.RawQuery, nil)
	form := formOf(t, send(t, req).body)
	form.Set("login", u.Email)
	form.Set("password", password)
	req, _ = http.NewRequest(http.MethodPost, f.url+"/t/acme/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	sameSite(req)
	return ssoCookie(send(t, req))
}

// signInAgainByChallenge does the same through the login URL of a client.
func (f *authFixture) signInAgainByChallenge(t *testing.T, cookie *http.Cookie, u directory.User) *http.Cookie {
	t.Helper()
	s := f.start(t, custom("prompt", "login"), withCookie(cookie))
	return ssoCookie(f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, u)), s.cookie, cookie))
}

// The same user who signs in again keeps the offline_access sessions, and a
// sign-out of the new sign-in ends them. Another user ends everything.
func TestSignInAgain(t *testing.T) {
	paths := map[string]func(f *authFixture, t *testing.T, c *http.Cookie, u directory.User) *http.Cookie{
		"built-in page":   (*authFixture).signInAgainOnPage,
		"login challenge": (*authFixture).signInAgainByChallenge,
	}
	for path, again := range paths {
		for _, sameUser := range []bool{true, false} {
			name := path + ", same user"
			if !sameUser {
				name = path + ", another user"
			}
			t.Run(name, func(t *testing.T) {
				f := newAuthFixture(t)
				in := f.signedIn(t, "web")
				bound := f.sessionOf(t, f.signInWith(t, in.cookie, "web2", "openid profile").body["access_token"].(string))
				user := f.ada
				if !sameUser {
					user = f.bob
				}
				fresh := again(f, t, in.cookie, user)
				if fresh == nil || fresh.Value == in.cookie.Value {
					t.Fatalf("no new cookie: %v", fresh)
				}
				if !f.ssoEnded(t, in.ssoID) || !f.sessionEnded(t, bound) {
					t.Error("the earlier sign-in or its session without offline_access is open")
				}
				if got := f.sessionEnded(t, in.sid); got == sameUser {
					t.Fatalf("offline_access session ended: %v", got)
				}
				if !sameUser {
					return
				}
				refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {in.refresh}}
				res := f.exchange(t, "acme", "web", f.secrets["acme/web"], refresh)
				if res.status != http.StatusOK {
					t.Fatalf("refresh: %d %v", res.status, res.body)
				}
				// Sign-out of the new sign-in, confirmed on the page.
				shown := f.logout(t, "acme", url.Values{}, withCookie(fresh))
				f.logoutPost(t, "acme", formOf(t, shown.body), withCookie(fresh), sameSite)
				if !f.sessionEnded(t, in.sid) {
					t.Error("sign-out did not end the kept session")
				}
			})
		}
	}
}
