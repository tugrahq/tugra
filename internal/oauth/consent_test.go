package oauth_test

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

const thirdCallback = "https://third.example.com/cb"

// thirdParty registers a client of acme that requires consent.
func (f *authFixture) thirdParty(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c := directory.Client{
		ID: "third", Name: "Third <Party>", RequireConsent: true,
		Grants:       []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken},
		RedirectURIs: []string{thirdCallback}, Scopes: []string{"openid", "profile", "email", "offline_access"},
	}
	if err := directory.CreateClient(ctx, f.pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	secret := directory.NewSecret()
	if _, err := directory.AddClientSecret(ctx, f.pool, "acme", c.ID, secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

func third(extra ...string) url.Values {
	return valid(append([]string{"client_id", "third", "redirect_uri", thirdCallback, "scope", "openid profile offline_access",
		"code_challenge", pkce, "code_challenge_method", "S256"}, extra...)...)
}

// consentForm is the consent page of a browser.
type consentForm struct {
	token, csrf, body string
	header            http.Header
}

// consentPage follows the redirect of an authorization request to the consent
// page.
func (f *authFixture) consentPage(t *testing.T, res reply, cookie *http.Cookie) consentForm {
	t.Helper()
	loc := res.location(t)
	if loc.Path != "/t/acme/consent" || !strings.HasPrefix(loc.String(), publicURL) || loc.Query().Get("code") != "" {
		t.Fatalf("redirect %s, want the consent page", loc)
	}
	page := f.openConsent(t, loc.Query().Get("request"), cookie)
	if page.StatusCode != http.StatusOK {
		t.Fatalf("consent page: %d\n%s", page.StatusCode, page.body)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.body)
	if csrf == nil {
		t.Fatalf("no form:\n%s", page.body)
	}
	return consentForm{token: loc.Query().Get("request"), csrf: html.UnescapeString(csrf[1]), body: page.body, header: page.Header}
}

func (f *authFixture) openConsent(t *testing.T, token string, cookie *http.Cookie) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/acme/consent?"+url.Values{"request": {token}}.Encode(), nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return send(t, req)
}

func (f *authFixture) answer(t *testing.T, page consentForm, decision string, cookie *http.Cookie, mods ...func(*http.Request, url.Values)) reply {
	t.Helper()
	form := url.Values{"request": {page.token}, "csrf": {page.csrf}, "decision": {decision}}
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/consent", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for _, m := range mods {
		m(req, form)
	}
	body := form.Encode()
	req.Body, req.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	return send(t, req)
}

// allow answers the consent page that res leads to and returns the code.
func (f *authFixture) allow(t *testing.T, res reply, cookie *http.Cookie) string {
	t.Helper()
	return codeOf(t, f.answer(t, f.consentPage(t, res, cookie), "allow", cookie))
}

func (f *authFixture) exchangeThird(t *testing.T, secret, code string) tokenReply {
	t.Helper()
	form := codeForm(code)
	form.Set("redirect_uri", thirdCallback)
	return f.exchange(t, "acme", "third", secret, form)
}

func TestConsentIsAskedAndStored(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)

	// A signed-in user sees the page, with the name of the application and the
	// scopes, and gets no code before the answer.
	page := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)
	for _, want := range []string{"Third &lt;Party&gt;", "ada@acme.com", "Know who you are", "See your name and username", "Keep access while you are not using it"} {
		if !strings.Contains(page.body, want) {
			t.Errorf("page lacks %q:\n%s", want, page.body)
		}
	}
	if strings.Contains(page.body, "See your email address") {
		t.Error("the page names a scope that was not asked for")
	}
	if page.header.Get("X-Frame-Options") != "DENY" || page.header.Get("Cache-Control") != "no-store" ||
		!strings.Contains(page.header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("headers %v", page.header)
	}

	res := f.answer(t, page, "allow", cookie)
	code := codeOf(t, res)
	if res.location(t).Query().Get("state") != "xyz" {
		t.Error("the state is lost")
	}
	// The page works once.
	wantPage(t, f.answer(t, page, "allow", cookie))
	tokens := f.exchangeThird(t, secret, code)
	if tokens.status != http.StatusOK || tokens.body["refresh_token"] == nil {
		t.Fatalf("exchange: %d %v", tokens.status, tokens.body)
	}
	if got := f.auditActions(t, "acme", "consent.grant"); len(got) != 1 || got[0].Target.ID != "third" || got[0].Actor.ID != directory.UUIDString(f.ada.ID) {
		t.Errorf("audit %+v", got)
	}

	// The same and fewer scopes are granted now, also with prompt=none.
	codeOf(t, f.get(t, "acme", third(), withCookie(cookie)))
	codeOf(t, f.get(t, "acme", third("scope", "openid", "prompt", "none"), withCookie(cookie)))
	// A new scope asks again, and the old ones stay granted.
	f.allow(t, f.get(t, "acme", third("scope", "openid email"), withCookie(cookie)), cookie)
	codeOf(t, f.get(t, "acme", third("scope", "openid profile email offline_access", "prompt", "none"), withCookie(cookie)))
	// prompt=consent asks although everything is granted.
	f.allow(t, f.get(t, "acme", third("prompt", "consent"), withCookie(cookie)), cookie)

	// The grant is of the user, not of the browser or of the client.
	bob, _ := f.session(t, "acme", f.bob)
	wantErrorAt(t, f.get(t, "acme", third("prompt", "none"), withCookie(bob)), thirdCallback, "consent_required")

	// The refresh works while the grant is there.
	refreshed := f.refresh(t, "third", secret, tokens.body["refresh_token"].(string))
	if refreshed.status != http.StatusOK {
		t.Fatalf("refresh: %d %v", refreshed.status, refreshed.body)
	}
}

func TestConsentDeny(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)
	res := f.answer(t, f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie), "deny", cookie)
	q := wantErrorAt(t, res, thirdCallback, "access_denied")
	if q.Get("state") != "xyz" {
		t.Error("the state is lost")
	}
	wantErrorAt(t, f.get(t, "acme", third("prompt", "none"), withCookie(cookie)), thirdCallback, "consent_required")
	if got := f.auditActions(t, "acme", "consent.deny"); len(got) != 1 {
		t.Errorf("audit %+v", got)
	}
}

// Only the browser sign-in that the page was made for can answer it, from the
// page itself.
func TestConsentFormIsBound(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)
	other, _ := f.session(t, "acme", f.ada)
	bob, _ := f.session(t, "acme", f.bob)
	page := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)

	for _, c := range []*http.Cookie{nil, other, bob} {
		wantPage(t, f.openConsent(t, page.token, c))
		wantPage(t, f.answer(t, page, "allow", c))
	}
	otherPage := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)
	for name, mod := range map[string]func(*http.Request, url.Values){
		"no csrf":             func(_ *http.Request, v url.Values) { v.Del("csrf") },
		"csrf of another":     func(_ *http.Request, v url.Values) { v.Set("csrf", otherPage.csrf) },
		"cross site":          func(r *http.Request, _ url.Values) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"no origin":           func(r *http.Request, _ url.Values) { r.Header.Del("Sec-Fetch-Site") },
		"another origin":      func(r *http.Request, _ url.Values) { r.Header.Set("Origin", "https://evil.example.com") },
		"no decision":         func(_ *http.Request, v url.Values) { v.Del("decision") },
		"an unknown decision": func(_ *http.Request, v url.Values) { v.Set("decision", "maybe") },
		"no request":          func(_ *http.Request, v url.Values) { v.Del("request") },
	} {
		t.Run(name, func(t *testing.T) { wantPage(t, f.answer(t, page, "allow", cookie, mod)) })
	}
	// None of them granted anything or used the request up.
	wantErrorAt(t, f.get(t, "acme", third("prompt", "none"), withCookie(cookie)), thirdCallback, "consent_required")
	codeOf(t, f.answer(t, page, "allow", cookie))
}

// The sign-in page, the custom login page and a prompt=consent that waits for a
// sign-in all come to the consent page.
func TestConsentAfterSigningIn(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)

	res := f.password(t, third())
	cookie := ssoCookie(res)
	f.allow(t, res, cookie)

	// With a grant, prompt=consent still shows the page after a new sign-in.
	res = f.password(t, third("prompt", "consent login"), cookie)
	cookie = ssoCookie(res)
	f.consentPage(t, res, cookie)
}

func TestRevokedConsentStopsTokens(t *testing.T) {
	f := newAuthFixture(t)
	secret := f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)
	code := f.allow(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)
	tokens := f.exchangeThird(t, secret, code)
	pending := codeOf(t, f.get(t, "acme", third(), withCookie(cookie)))
	sid := f.sessionOf(t, tokens.body["access_token"].(string))
	other := f.signIn(t, "web", "openid offline_access")

	if err := directory.RevokeConsent(context.Background(), f.pool, "acme", f.ada.ID, "third"); err != nil {
		t.Fatal(err)
	}
	if !f.sessionEnded(t, sid) {
		t.Error("the session of the application goes on")
	}
	if f.sessionEnded(t, f.sessionOf(t, other.body["access_token"].(string))) {
		t.Error("the session of another application ended")
	}
	wantGrantError(t, f.refresh(t, "third", secret, tokens.body["refresh_token"].(string)), http.StatusBadRequest, "invalid_grant")
	// A code that waited is of no use.
	wantGrantError(t, f.exchangeThird(t, secret, pending), http.StatusBadRequest, "invalid_grant")
	wantErrorAt(t, f.get(t, "acme", third("prompt", "none"), withCookie(cookie)), thirdCallback, "consent_required")
}

// A client that requires consent only from now on: what it got before cannot be
// refreshed.
func TestConsentRequiredLaterStopsRefresh(t *testing.T) {
	f := newAuthFixture(t)
	tokens := f.signIn(t, "web", "openid offline_access")
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET require_consent = true WHERE tenant_id = 'acme' AND id = 'web'"); err != nil {
		t.Fatal(err)
	}
	wantGrantError(t, f.refresh(t, "web", f.secrets["acme/web"], tokens.body["refresh_token"].(string)), http.StatusBadRequest, "invalid_grant")
}

// The custom login page of a client leads to the consent page too.
func TestConsentAfterACustomLogin(t *testing.T) {
	f := newAuthFixture(t)
	if _, err := f.pool.Exec(context.Background(), "UPDATE clients SET require_consent = true WHERE tenant_id = 'acme' AND id = 'custom'"); err != nil {
		t.Fatal(err)
	}
	s := f.start(t, valid("client_id", "custom", "scope", "openid"))
	res := f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie)
	f.consentPage(t, res, ssoCookie(res))
}

func (f *authFixture) sql(t *testing.T, query string) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), query); err != nil {
		t.Fatal(err)
	}
}

// noCode fails if the answer lets the client go on.
func noCode(t *testing.T, res reply) {
	t.Helper()
	if loc := res.Header.Get("Location"); strings.Contains(loc, "code=") || strings.Contains(loc, "/consent?") {
		t.Fatalf("redirect %s", loc)
	}
}

// What cannot be read or stored is not taken as granted.
func TestConsentFailsClosed(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)
	page := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)

	f.sql(t, "ALTER TABLE consents RENAME TO consents_gone")
	noCode(t, f.get(t, "acme", third(), withCookie(cookie)))
	noCode(t, f.answer(t, page, "allow", cookie))
	f.sql(t, "ALTER TABLE consents_gone RENAME TO consents")

	// The page cannot be made or opened without the store of one-time tokens.
	f.sql(t, "ALTER TABLE one_time_tokens RENAME TO one_time_tokens_gone")
	noCode(t, f.get(t, "acme", third(), withCookie(cookie)))
	if res := f.openConsent(t, page.token, cookie); strings.Contains(res.body, `name="csrf"`) {
		t.Error("a form without its request")
	}
	noCode(t, f.answer(t, page, "allow", cookie))
}

func TestConsentOfAUserWithoutAnEmailAddress(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)
	f.sql(t, "UPDATE users SET email = NULL, username = 'lovelace' WHERE tenant_id = 'acme' AND email = 'ada@acme.com'")
	cookie, _ := f.session(t, "acme", f.ada)
	if page := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie); !strings.Contains(page.body, "lovelace") {
		t.Errorf("%s", page.body)
	}
}

// The request is checked again when the page is opened and answered.
func TestConsentOfADisabledClient(t *testing.T) {
	f := newAuthFixture(t)
	f.thirdParty(t)
	cookie, _ := f.session(t, "acme", f.ada)
	page := f.consentPage(t, f.get(t, "acme", third(), withCookie(cookie)), cookie)
	f.sql(t, "UPDATE clients SET disabled = true WHERE tenant_id = 'acme' AND id = 'third'")
	if res := f.openConsent(t, page.token, cookie); strings.Contains(res.body, `name="csrf"`) {
		t.Error("the page of a disabled client has a form")
	}
	noCode(t, f.answer(t, page, "allow", cookie))
}
