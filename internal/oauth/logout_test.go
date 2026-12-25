package oauth_test

import (
	"context"
	"github.com/jackc/pgx/v5/pgtype"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/sso"
)

var hiddenField = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

// formOf returns the hidden fields of the form on a page, as a browser sends them.
func formOf(t *testing.T, body string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("csrf") == "" {
		t.Fatalf("the page has no csrf field:\n%s", body)
	}
	return v
}

func (f *authFixture) logout(t *testing.T, tenant string, q url.Values, mods ...func(*http.Request)) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/"+tenant+"/logout?"+q.Encode(), nil)
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// sameSite makes a form post look like one that a page of Tugra sent.
func sameSite(r *http.Request) {
	r.Header.Set("Origin", publicURL)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
}

func (f *authFixture) logoutPost(t *testing.T, tenant string, form url.Values, mods ...func(*http.Request)) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// signedIn is a sign-in of ada at a client, with what a test needs to look at it.
type signedIn struct {
	cookie  *http.Cookie
	ssoID   string
	res     tokenReply
	sid     string
	idToken string
	refresh string
	access  string
}

func (f *authFixture) signedIn(t *testing.T, client string) signedIn {
	t.Helper()
	cookie, s := f.session(t, "acme", f.ada)
	return f.signedInWith(t, cookie, directory.UUIDString(s.ID), client)
}

func (f *authFixture) signedInWith(t *testing.T, cookie *http.Cookie, ssoID, client string) signedIn {
	t.Helper()
	res := f.signInWith(t, cookie, client, "openid profile offline_access")
	out := signedIn{cookie: cookie, ssoID: ssoID, res: res}
	out.access, _ = res.body["access_token"].(string)
	out.idToken, _ = res.body["id_token"].(string)
	out.refresh, _ = res.body["refresh_token"].(string)
	out.sid = f.sessionOf(t, out.access)
	return out
}

func (f *authFixture) ssoEnded(t *testing.T, id string) bool {
	t.Helper()
	var ended bool
	if err := f.pool.QueryRow(context.Background(), `SELECT ended_at IS NOT NULL FROM sso_sessions WHERE tenant_id = 'acme' AND id = $1::uuid`, id).Scan(&ended); err != nil {
		t.Fatal(err)
	}
	return ended
}

// wantCleared checks that the response tells the browser to drop the cookie.
func wantCleared(t *testing.T, res reply, cleared bool) {
	t.Helper()
	got := false
	for _, c := range res.Cookies() {
		if c.Name == "__Secure-tugra_sso" && c.MaxAge < 0 && c.Value == "" {
			got = true
		}
	}
	if got != cleared {
		t.Errorf("cookie cleared: %v, want %v (%v)", got, cleared, res.Header["Set-Cookie"])
	}
}

func wantRedirect(t *testing.T, res reply, to string) url.Values {
	t.Helper()
	if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want a redirect to %s\n%s", res.StatusCode, to, res.body)
	}
	loc := res.location(t)
	base := *loc
	base.RawQuery = ""
	if base.String() != to {
		t.Fatalf("redirect %s, want %s", loc, to)
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Errorf("headers %v", res.Header)
	}
	return loc.Query()
}

func TestLogoutWithHint(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	// A second application of the same browser sign-in.
	other := f.signedInWith(t, in.cookie, in.ssoID, "web2")

	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}, "state": {"a b&c=d/é"}}, withCookie(in.cookie))
	q := wantRedirect(t, res, signedOut)
	if q.Get("state") != "a b&c=d/é" || len(q) != 1 {
		t.Errorf("query %v", q)
	}
	wantCleared(t, res, true)
	if !f.ssoEnded(t, in.ssoID) || !f.sessionEnded(t, in.sid) || !f.sessionEnded(t, other.sid) {
		t.Error("the sessions are still open")
	}
	// The tokens of the sign-in stop working.
	if info := f.userinfo(t, "acme", http.MethodGet, bearer(in.access)); info.status != http.StatusUnauthorized {
		t.Errorf("UserInfo: %d", info.status)
	}
	refresh := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {in.refresh}})
	wantGrantError(t, refresh, http.StatusBadRequest, "invalid_grant")
	// The cookie is of no use any more.
	if _, err := f.sso.FromRequest(context.Background(), cookieRequest(in.cookie), "acme"); err == nil {
		t.Error("the cookie still names a session")
	}

	events := f.auditActions(t, "acme", "session.end")
	if len(events) != 1 {
		t.Fatalf("%d session.end events", len(events))
	}
	e := events[0]
	if e.Outcome != "success" || e.Actor.Type != "user" || e.Actor.ID != directory.UUIDString(f.ada.ID) || e.Target.Type != "session" || e.Target.ID != in.sid {
		t.Errorf("event %+v", e)
	}
	if e.Details["via"] != "logout" || e.Details["client"] != "web" {
		t.Errorf("details %v", e.Details)
	}
	for _, secret := range []string{in.idToken, in.refresh, in.access, in.cookie.Value} {
		if strings.Contains(f.logs.String(), secret) {
			t.Error("a secret is in the log")
		}
		if strings.Contains(mustJSON(e.Details), secret) {
			t.Error("a secret is in the event")
		}
	}

	// The same request again is fine: the hint says who the application means.
	again := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie))
	wantRedirect(t, again, signedOut)
}

// A sign-in that ran out leaves the sessions of offline_access open: UserInfo
// answers them, and a sign-out with their ID token still ends them.
func TestOfflineAccessAfterTheSignInRanOut(t *testing.T) {
	ctx := context.Background()
	f := newAuthFixture(t)
	f.grant(t)
	in := f.signedIn(t, "web")
	// An application of the same sign-in without offline_access.
	bound := f.signInWith(t, in.cookie, "web2", "openid profile")
	boundAccess := bound.body["access_token"].(string)
	if _, err := f.pool.Exec(ctx, "UPDATE sso_sessions SET created_at = now() - interval '25 hours'"); err != nil {
		t.Fatal(err)
	}
	if err := sso.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}

	if info := f.userinfo(t, "acme", http.MethodGet, bearer(in.access)); info.status != http.StatusOK {
		t.Errorf("UserInfo with offline_access: %d %s", info.status, info.raw)
	}
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(boundAccess)), 401, "invalid_token")

	wantRedirect(t, f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}), signedOut)
	wantInfoError(t, f.userinfo(t, "acme", http.MethodGet, bearer(in.access)), 401, "invalid_token")
	res := f.exchange(t, "acme", "web", f.secrets["acme/web"], url.Values{"grant_type": {"refresh_token"}, "refresh_token": {in.refresh}})
	wantGrantError(t, res, http.StatusBadRequest, "invalid_grant")
}

func TestLogoutWithHintWithoutRedirect(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "state": {"x"}}, withCookie(in.cookie))
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(res.body, "signed out") {
		t.Fatalf("%d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", res.Header)
	}
	wantCleared(t, res, true)
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
}

func TestLogoutByPost(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	// An application may post its request as a form (OpenID Connect RP-Initiated Logout, section 2).
	res := f.logoutPost(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut + "?from=idp"}, "state": {"s"}}, withCookie(in.cookie))
	q := wantRedirect(t, res, signedOut)
	if res.StatusCode != http.StatusSeeOther || q.Get("from") != "idp" || q.Get("state") != "s" {
		t.Errorf("%d %v", res.StatusCode, q)
	}
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
}

func TestLogoutWithoutCookie(t *testing.T) {
	// The application holds the hint, the browser lost the cookie: the sign-in
	// that the hint names ends all the same.
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}})
	wantRedirect(t, res, signedOut)
	if !f.ssoEnded(t, in.ssoID) || !f.sessionEnded(t, in.sid) {
		t.Error("the sessions are still open")
	}
	wantCleared(t, res, false)
}

func TestLogoutRefusesAnUnregisteredRedirect(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	for name, uri := range map[string]string{
		"other host":       "https://evil.example.com/signed-out",
		"redirect uri":     callback, // registered for sign-in, not for sign-out
		"other path":       signedOut + "/x",
		"other port":       "https://app.example.com:8443/signed-out",
		"trailing slash":   signedOut + "/",
		"other query":      signedOut + "?from=other",
		"fragment":         signedOut + "#x",
		"other scheme":     "http://app.example.com/signed-out",
		"relative":         "/signed-out",
		"javascript":       "javascript:alert(1)",
		"another client's": "https://app.example.com/bye",
	} {
		t.Run(name, func(t *testing.T) {
			res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {uri}, "state": {"x"}}, withCookie(in.cookie))
			wantPage(t, res)
			if res.StatusCode != http.StatusBadRequest || strings.Contains(res.body, "evil") {
				t.Errorf("%d\n%s", res.StatusCode, res.body)
			}
			wantCleared(t, res, false)
			if f.ssoEnded(t, in.ssoID) || f.sessionEnded(t, in.sid) {
				t.Error("the session ended")
			}
		})
	}
}

func TestLogoutWithoutAValidHintAsksFirst(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	bob := f.signedInAsToken(t, f.bob)
	other := f.signedIn(t, "web") // another browser of ada
	access := f.signedIn(t, "web").access

	expiredFor := func(sub, aud string) string { return f.idToken(t, "acme", sub, aud) }
	ada := directory.UUIDString(f.ada.ID)
	hints := map[string]string{
		"none":                        "",
		"garbage":                     "not-a-token",
		"an access token":             access,
		"a token of a user":           expiredFor(ada, "web"), // has no sid
		"a token for another":         f.otherTenantHint(t, in),
		"a tampered token":            in.idToken[:len(in.idToken)-3] + "AAA",
		"a session of another user":   f.idToken(t, "acme", ada, "web", func(c map[string]any) { c["sid"] = bob.sid }),
		"a session of another client": f.idToken(t, "acme", ada, "web", func(c map[string]any) { c["sid"] = f.signedIn(t, "web2").sid }),
		"an unknown session":          f.idToken(t, "acme", ada, "web", func(c map[string]any) { c["sid"] = "00000000-0000-4000-8000-000000000000" }),
		"a malformed session":         f.idToken(t, "acme", ada, "web", func(c map[string]any) { c["sid"] = "x" }),
	}
	_ = other
	for name, hint := range hints {
		t.Run(name, func(t *testing.T) {
			q := url.Values{"post_logout_redirect_uri": {signedOut}, "state": {"x"}}
			if hint != "" {
				q.Set("id_token_hint", hint)
			}
			res := f.logout(t, "acme", q, withCookie(in.cookie))
			if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" {
				t.Fatalf("%d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
			}
			form := formOf(t, res.body)
			if form.Get("post_logout_redirect_uri") != "" || form.Get("state") != "" {
				t.Errorf("the form carries an address without a client: %v", form)
			}
			wantCleared(t, res, false)
			if f.ssoEnded(t, in.ssoID) || f.sessionEnded(t, in.sid) {
				t.Error("the session ended without the user's say")
			}
		})
	}
}

// otherTenantHint is an ID token of a client of globex.
func (f *authFixture) otherTenantHint(t *testing.T, in signedIn) string {
	t.Helper()
	return f.idTokenOf(t, "globex", directory.UUIDString(f.ada.ID), "web", in.sid)
}

func (f *authFixture) idTokenOf(t *testing.T, tenant, sub, aud, sid string) string {
	t.Helper()
	return f.idToken(t, tenant, sub, aud, func(c map[string]any) { c["sid"] = sid })
}

func (f *authFixture) signedInAsToken(t *testing.T, user directory.User) signedIn {
	t.Helper()
	cookie, s := f.session(t, "acme", user)
	return f.signedInWith(t, cookie, directory.UUIDString(s.ID), "web")
}

func TestLogoutConfirmation(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	q := url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}, "state": {"a b&c"}}
	page := f.logout(t, "acme", q, withCookie(in.cookie))
	wantNoRedirectPage(t, page)
	form := formOf(t, page.body)
	if form.Get("client_id") != "web" || form.Get("post_logout_redirect_uri") != signedOut || form.Get("state") != "a b&c" {
		t.Fatalf("form %v", form)
	}
	if f.ssoEnded(t, in.ssoID) {
		t.Fatal("the session ended before the user said so")
	}
	// The token is the same on a reload, and the page names the way out.
	if again := formOf(t, f.logout(t, "acme", q, withCookie(in.cookie)).body); again.Get("csrf") != form.Get("csrf") {
		t.Error("the csrf token changes with a reload")
	}

	res := f.logoutPost(t, "acme", form, withCookie(in.cookie), sameSite)
	back := wantRedirect(t, res, signedOut)
	if res.StatusCode != http.StatusSeeOther || back.Get("state") != "a b&c" {
		t.Errorf("%d %v", res.StatusCode, back)
	}
	wantCleared(t, res, true)
	if !f.ssoEnded(t, in.ssoID) || !f.sessionEnded(t, in.sid) {
		t.Error("the sessions are still open")
	}
	events := f.auditActions(t, "acme", "session.end")
	if len(events) != 1 || events[0].Actor.ID != directory.UUIDString(f.ada.ID) || events[0].Details["via"] != "logout" || events[0].Details["confirmed"] != true {
		t.Errorf("events %+v", events)
	}
}

func wantNoRedirectPage(t *testing.T, res reply) {
	t.Helper()
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("%d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
	if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", res.Header)
	}
}

// A state without an application is bound to the token of the page, so the form
// has to send it back (the conformance test oidcc-rp-initiated-logout-only-state).
func TestLogoutConfirmationWithOnlyAState(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	page := f.logout(t, "acme", url.Values{"state": {"abc"}}, withCookie(in.cookie))
	wantNoRedirectPage(t, page)
	res := f.logoutPost(t, "acme", formOf(t, page.body), withCookie(in.cookie), sameSite)
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(res.body, "signed out") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
}

func TestLogoutConfirmationLinksToTheAccountPage(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	link := `<a href="account">`
	if page := f.logout(t, "acme", url.Values{}, withCookie(in.cookie)); !strings.Contains(page.body, link) {
		t.Errorf("no link to the account page:\n%s", page.body)
	}
	if _, err := f.pool.Exec(context.Background(), `UPDATE tenants SET account_page = 'off' WHERE id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if page := f.logout(t, "acme", url.Values{}, withCookie(in.cookie)); strings.Contains(page.body, link) || !strings.Contains(page.body, "<form") {
		t.Errorf("link under off:\n%s", page.body)
	}
}

func TestLogoutConfirmationWithoutAnApplication(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	page := f.logout(t, "acme", url.Values{}, withCookie(in.cookie))
	wantNoRedirectPage(t, page)
	res := f.logoutPost(t, "acme", formOf(t, page.body), withCookie(in.cookie), sameSite)
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(res.body, "signed out") {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	wantCleared(t, res, true)
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
}

func TestLogoutConfirmationCSRF(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	q := url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}, "state": {"x"}}
	good := formOf(t, f.logout(t, "acme", q, withCookie(in.cookie)).body)
	// The token of another browser's page.
	bob := f.signedInAsToken(t, f.bob)
	foreign := formOf(t, f.logout(t, "acme", q, withCookie(bob.cookie)).body)

	with := func(k, v string) url.Values {
		c := url.Values{}
		for key, vals := range good {
			c[key] = append([]string(nil), vals...)
		}
		c.Set(k, v)
		return c
	}
	tests := map[string]struct {
		form url.Values
		mods []func(*http.Request)
	}{
		"no token":                {with("csrf", ""), nil},
		"a token of another page": {with("csrf", foreign.Get("csrf")), nil},
		"not base64":              {with("csrf", "%%%"), nil},
		"another address":         {with("post_logout_redirect_uri", signedOut+"?from=idp"), nil},
		"an unregistered address": {with("post_logout_redirect_uri", "https://evil.example.com/"), nil},
		"another state":           {with("state", "y"), nil},
		"another client":          {with("client_id", "web2"), nil},
		"a cross-site post": {good, []func(*http.Request){func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			r.Header.Set("Origin", "https://evil.example.com")
		}}},
		"another origin": {good, []func(*http.Request){func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.com") }}},
		"no origin":      {good, []func(*http.Request){func(r *http.Request) { r.Header.Del("Origin"); r.Header.Del("Sec-Fetch-Site") }}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			mods := append([]func(*http.Request){withCookie(in.cookie), sameSite}, tc.mods...)
			res := f.logoutPost(t, "acme", tc.form, mods...)
			wantPage(t, res)
			if res.StatusCode != http.StatusForbidden {
				t.Errorf("status %d", res.StatusCode)
			}
			wantCleared(t, res, false)
			if f.ssoEnded(t, in.ssoID) || f.sessionEnded(t, in.sid) || f.ssoEnded(t, bob.ssoID) {
				t.Error("a session ended")
			}
		})
	}
	// The token of the page does not work in another tenant.
	if res := f.logoutPost(t, "globex", good, withCookie(in.cookie), sameSite); res.StatusCode != http.StatusForbidden {
		t.Errorf("globex: %d", res.StatusCode)
	}
	if got := f.logoutPost(t, "acme", good, withCookie(in.cookie), sameSite); got.StatusCode != http.StatusSeeOther {
		t.Errorf("the good form: %d\n%s", got.StatusCode, got.body)
	}
}

func TestLogoutConfirmedRequestIsCheckedAgain(t *testing.T) {
	// The hidden fields are signed, but the client may have lost the address
	// since the page was shown.
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	q := url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}}
	form := formOf(t, f.logout(t, "acme", q, withCookie(in.cookie)).body)
	if _, err := f.pool.Exec(context.Background(), `UPDATE clients SET post_logout_redirect_uris = '{}' WHERE tenant_id = 'acme' AND id = 'web'`); err != nil {
		t.Fatal(err)
	}
	res := f.logoutPost(t, "acme", form, withCookie(in.cookie), sameSite)
	wantPage(t, res)
	if res.StatusCode != http.StatusBadRequest || f.ssoEnded(t, in.ssoID) {
		t.Errorf("%d, ended %v", res.StatusCode, f.ssoEnded(t, in.ssoID))
	}
}

func TestLogoutWithoutASession(t *testing.T) {
	f := newAuthFixture(t)
	// Nothing to end: the registered address is where the user goes.
	q := url.Values{"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}, "state": {"x"}}
	wantRedirect(t, f.logout(t, "acme", q), signedOut)
	// Without an application, a page says so.
	res := f.logout(t, "acme", url.Values{})
	if res.StatusCode != http.StatusOK || res.Header.Get("Location") != "" || !strings.Contains(res.body, "signed out") {
		t.Errorf("%d\n%s", res.StatusCode, res.body)
	}
	// An address that is not registered is refused.
	q.Set("post_logout_redirect_uri", "https://evil.example.com/")
	wantPage(t, f.logout(t, "acme", q))
}

func TestLogoutRefusesBadRequests(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	long := strings.Repeat("a", 9000)
	tests := map[string]url.Values{
		"unknown client":         {"client_id": {"nobody"}},
		"disabled client":        {"client_id": {"off"}},
		"control in client_id":   {"client_id": {"web\x00"}},
		"long client_id":         {"client_id": {long}},
		"long hint":              {"id_token_hint": {long}},
		"long address":           {"client_id": {"web"}, "post_logout_redirect_uri": {"https://app.example.com/" + long}},
		"long state":             {"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}, "state": {strings.Repeat("s", 600)}},
		"control in state":       {"client_id": {"web"}, "post_logout_redirect_uri": {signedOut}, "state": {"a\nb"}},
		"repeated client_id":     {"client_id": {"web", "web"}},
		"repeated hint":          {"id_token_hint": {in.idToken, in.idToken}},
		"repeated address":       {"client_id": {"web"}, "post_logout_redirect_uri": {signedOut, signedOut}},
		"repeated state":         {"state": {"a", "b"}},
		"client of another hint": {"client_id": {"web2"}, "id_token_hint": {in.idToken}},
	}
	for name, q := range tests {
		t.Run(name, func(t *testing.T) {
			res := f.logout(t, "acme", q, withCookie(in.cookie))
			wantPage(t, res)
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("status %d", res.StatusCode)
			}
			if f.ssoEnded(t, in.ssoID) {
				t.Error("the session ended")
			}
		})
	}
	// A client that matches the hint is fine.
	wantRedirect(t, f.logout(t, "acme", url.Values{"client_id": {"web"}, "id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie)), signedOut)

	// A POST that is not a small form.
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/logout", strings.NewReader("id_token_hint=x"))
	req.Header.Set("Content-Type", "application/json")
	if res := send(t, req); res.StatusCode != http.StatusBadRequest {
		t.Errorf("json: %d", res.StatusCode)
	}
	if res := f.logoutPost(t, "acme", url.Values{"state": {strings.Repeat("a", 20000)}}); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("large: %d", res.StatusCode)
	}
}

func TestLogoutTouchesOnlyItsOwnSessions(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	bob := f.signedInAsToken(t, f.bob)
	// Ada signs in again in another browser.
	second := f.signedIn(t, "web")
	// The same user in another tenant.
	globex := f.globexSession(t)

	wantRedirect(t, f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie)), signedOut)
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
	for name, s := range map[string]signedIn{"bob": bob, "ada in another browser": second} {
		if f.ssoEnded(t, s.ssoID) || f.sessionEnded(t, s.sid) {
			t.Errorf("the session of %s ended", name)
		}
		if info := f.userinfo(t, "acme", http.MethodGet, bearer(s.access)); info.status != http.StatusOK {
			t.Errorf("UserInfo of %s: %d", name, info.status)
		}
	}
	var open int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sso_sessions WHERE tenant_id = 'globex' AND ended_at IS NULL AND id = $1::uuid`, globex).Scan(&open); err != nil || open != 1 {
		t.Errorf("the session of globex: %d, %v", open, err)
	}

	// A hint of another tenant ends nothing, and the cookie of one tenant is not
	// sent to another.
	hint := f.idTokenOf(t, "globex", directory.UUIDString(f.ada.ID), "web", second.sid)
	res := f.logout(t, "globex", url.Values{"id_token_hint": {hint}}, withCookie(second.cookie))
	wantNoRedirectPage(t, res)
	if f.ssoEnded(t, second.ssoID) {
		t.Error("a hint of another tenant ended a session")
	}
	// The same session id with the hint of this tenant works only here.
	hint = f.idTokenOf(t, "acme", directory.UUIDString(f.ada.ID), "web", second.sid)
	if res := f.logout(t, "globex", url.Values{"id_token_hint": {hint}}); res.StatusCode != http.StatusOK || f.ssoEnded(t, second.ssoID) {
		t.Errorf("globex took a hint of acme: %d", res.StatusCode)
	}
}

func (f *authFixture) globexSession(t *testing.T) string {
	t.Helper()
	users, err := directory.ListUsers(context.Background(), f.pool, "globex", pgtype.UUID{Valid: true}, 10)
	if err != nil || len(users) == 0 {
		t.Fatal(err)
	}
	_, s := f.session(t, "globex", users[0])
	return directory.UUIDString(s.ID)
}

func TestLogoutOfAnotherUsersBrowser(t *testing.T) {
	// The hint names ada's sign-in, the cookie is bob's: ada's sign-in ends, bob's
	// stays and keeps its cookie.
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	bob := f.signedInAsToken(t, f.bob)
	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(bob.cookie))
	wantRedirect(t, res, signedOut)
	wantCleared(t, res, false)
	if !f.ssoEnded(t, in.ssoID) || f.ssoEnded(t, bob.ssoID) {
		t.Error("the wrong session ended")
	}
}

func TestLogoutWhenTheHintSessionEnded(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	if err := f.sso.End(context.Background(), "acme", mustUUID(t, in.ssoID)); err != nil {
		t.Fatal(err)
	}
	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie))
	wantRedirect(t, res, signedOut)
}

func TestLogoutServerErrors(t *testing.T) {
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	f.keysDown.Store(true)
	res := f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie))
	wantPage(t, res)
	if res.StatusCode != http.StatusInternalServerError || f.ssoEnded(t, in.ssoID) || strings.Contains(res.body, "down") {
		t.Errorf("%d\n%s", res.StatusCode, res.body)
	}
	if !strings.Contains(f.logs.String(), "keys are down") {
		t.Error("the error is not logged")
	}
	f.keysDown.Store(false)
	// A database that fails does not leave a redirect behind.
	if _, err := f.pool.Exec(context.Background(), `ALTER TABLE sessions RENAME TO sessions_gone`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `ALTER TABLE IF EXISTS sessions_gone RENAME TO sessions`)
	})
	res = f.logout(t, "acme", url.Values{"id_token_hint": {in.idToken}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie))
	wantPage(t, res)
	if res.StatusCode != http.StatusInternalServerError || res.Header.Get("Location") != "" {
		t.Errorf("%d", res.StatusCode)
	}
}

func TestLogoutSystemRealmHasNone(t *testing.T) {
	f := newAuthFixture(t)
	req, _ := http.NewRequest(http.MethodGet, f.url+"/system/logout", nil)
	if res := send(t, req); res.StatusCode != http.StatusNotFound {
		t.Errorf("status %d", res.StatusCode)
	}
}

func mustUUID(t *testing.T, s string) (id pgtype.UUID) {
	t.Helper()
	if err := id.Scan(s); err != nil {
		t.Fatal(err)
	}
	return id
}

func cookieRequest(c *http.Cookie) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(c)
	return r
}

func TestLogoutAcceptsAnExpiredHint(t *testing.T) {
	// idToken makes tokens that expired a day ago: the application may hold such
	// a token long after the user signed in.
	f := newAuthFixture(t)
	in := f.signedIn(t, "web")
	hint := f.idTokenOf(t, "acme", directory.UUIDString(f.ada.ID), "web", in.sid)
	res := f.logout(t, "acme", url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {signedOut}}, withCookie(in.cookie))
	wantRedirect(t, res, signedOut)
	if !f.ssoEnded(t, in.ssoID) {
		t.Error("the session is still open")
	}
}
