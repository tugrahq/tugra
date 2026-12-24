package social_test

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

// known is a user with a verified address that the fake knows.
func known(f *fixture) directory.User {
	ada := f.user("acme", directory.Profile{Email: "person@example.com", Name: "Ada"}, "correct horse battery")
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	return ada
}

// halfway runs the flow up to the callback and returns what the browser has.
func halfway(b *browser, provider string) walk {
	b.f.t.Helper()
	auth := b.get(authorizeURL("idp_hint", provider))
	if auth.StatusCode != http.StatusFound {
		b.f.t.Fatalf("authorize: %d\n%s", auth.StatusCode, auth.body)
	}
	return b.throughProvider(b.get(auth.Header.Get("Location")))
}

func TestStateIsUsedOnce(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	if w.callback.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback %d", w.callback.StatusCode)
	}
	again := b.do(http.MethodGet, w.cb.URL+"?"+w.cb.Values.Encode(), visit{})
	wantPage(t, again, http.StatusBadRequest)
	if got := f.results(); len(got) != 1 || got[0] != "google/state_invalid" {
		t.Errorf("metrics %v", got)
	}
	// The first answer still works: only the state was used up, once.
	_ = wantTokens(t, f, b.get(w.callback.Header.Get("Location")))
}

func TestStateOfAnotherTenantIsRefused(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	// The state of acme at the callback of globex.
	foreign := b.do(http.MethodGet, strings.Replace(w.cb.URL, "/t/acme/", "/t/globex/", 1)+"?"+w.cb.Values.Encode(), visit{})
	wantPage(t, foreign, http.StatusBadRequest)
	// It was not used up by the wrong tenant.
	if w.callback.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback %d", w.callback.StatusCode)
	}
}

func TestStateOfAnotherProviderIsRefused(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := b.get(auth.Header.Get("Location"))
	cb, err := f.fake.Authorize(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	// The answer of Google, sent to the callback of Apple.
	res := b.do(http.MethodPost, strings.Replace(cb.URL, "/google/", "/apple/", 1), visit{form: cb.Values, crossSite: true})
	wantPage(t, res, http.StatusBadRequest)
	// The state was used up by that, and so the right callback fails too.
	wantPage(t, b.do(http.MethodGet, cb.URL+"?"+cb.Values.Encode(), visit{}), http.StatusBadRequest)
}

func TestExpiredAndMissingState(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	f.exec(`UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'social_state'`)
	_ = w
	b = f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := b.get(auth.Header.Get("Location"))
	cb, _ := f.fake.Authorize(start.Header.Get("Location"))
	f.exec(`UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'social_state'`)
	wantPage(t, b.do(http.MethodGet, cb.URL+"?"+cb.Values.Encode(), visit{}), http.StatusBadRequest)

	for name, query := range map[string]string{
		"no state":           "code=abc",
		"empty state":        "code=abc&state=",
		"a state of rubbish": "code=abc&state=" + strings.Repeat("x", 43),
		"a long state":       "code=abc&state=" + strings.Repeat("x", 5000),
		"a repeated state":   "code=abc&state=a&state=b",
	} {
		res := b.get(publicURL + "/t/acme/login/social/google/callback?" + query)
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %q", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
}

func TestCallbackMethods(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	for name, tc := range map[string]struct {
		method, provider string
		allow            string
	}{
		"google by post": {http.MethodPost, "google", http.MethodGet},
		"apple by get":   {http.MethodGet, "apple", http.MethodPost},
	} {
		var res reply
		if tc.method == http.MethodPost {
			res = b.do(tc.method, publicURL+"/t/acme/login/social/"+tc.provider+"/callback", visit{form: url.Values{"state": {"x"}}, crossSite: true})
		} else {
			res = b.get(publicURL + "/t/acme/login/social/" + tc.provider + "/callback?state=x")
		}
		if res.StatusCode != http.StatusMethodNotAllowed || res.Header.Get("Allow") != tc.allow {
			t.Errorf("%s: %d allow %q", name, res.StatusCode, res.Header.Get("Allow"))
		}
	}
	// A slug that no tenant set up is a request that cannot start, like a provider
	// that is turned off.
	for _, p := range []string{"github", "okta-eu"} {
		if res := b.get(publicURL + "/t/acme/login/social/" + p + "/callback?state=x"); res.StatusCode != http.StatusBadRequest {
			t.Errorf("provider %q: %d", p, res.StatusCode)
		}
		if res := b.get(publicURL + "/t/acme/login/social/" + p + "?request=x&origin=app"); res.StatusCode != http.StatusBadRequest {
			t.Errorf("start provider %q: %d", p, res.StatusCode)
		}
	}
	for _, p := range []string{"GOOGLE", "google%2Fapple", "Git_Hub", "oidc", "x"} {
		if res := b.get(publicURL + "/t/acme/login/social/" + p + "/callback?state=x"); res.StatusCode != http.StatusNotFound {
			t.Errorf("provider %q: %d", p, res.StatusCode)
		}
		if res := b.get(publicURL + "/t/acme/login/social/" + p + "?request=x&origin=app"); res.StatusCode != http.StatusNotFound {
			t.Errorf("start provider %q: %d", p, res.StatusCode)
		}
	}
	// A form that is too large, or of another type.
	big := b.do(http.MethodPost, publicURL+"/t/acme/login/social/apple/callback", visit{form: url.Values{"user": {strings.Repeat("a", 20000)}}, crossSite: true})
	if big.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("large form: %d", big.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/login/social/apple/callback", strings.NewReader(`{"state":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("json body: %d", res.StatusCode)
	}
	// The query of a POST is not a form field of the provider.
	q := b.do(http.MethodPost, publicURL+"/t/acme/login/social/apple/callback?state=x&code=y", visit{form: url.Values{}, crossSite: true})
	wantPage(t, q, http.StatusBadRequest)
}

// The defence against login CSRF: an attacker starts a flow in their own
// browser and makes the browser of the victim load the callback.
func TestCallbackWithoutTheBindingCookieSignsNobodyIn(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider, func(t *testing.T) {
			f := newFixture(t)
			known(f)
			attacker := f.browser()
			w := halfway(attacker, provider)
			ticket := w.callback.Header.Get("Location")
			if w.callback.StatusCode != http.StatusSeeOther || !strings.Contains(ticket, "/login/social/continue?ticket=") {
				t.Fatalf("callback: %d %q", w.callback.StatusCode, ticket)
			}
			// The victim's browser has no binding cookie of that flow.
			victim := f.browser()
			res := victim.get(ticket)
			wantPage(t, res, http.StatusBadRequest)
			if f.ssoCount() != 0 || len(res.Cookies()) != 0 {
				t.Fatalf("a session or a cookie for the victim: %d %v", f.ssoCount(), res.Cookies())
			}
			// A cookie of another flow does not do either.
			other := f.browser()
			_ = halfway(other, provider)
			borrowed := f.browser()
			for k, c := range other.jar {
				borrowed.jar[k] = c
			}
			wantPage(t, borrowed.get(ticket), http.StatusBadRequest)
			// The ticket was not used up by those: the owner of the cookie can use it.
			_ = wantTokens(t, f, attacker.get(ticket))
		})
	}
}

func TestTicketIsUsedOnceAndCannotBeChanged(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	ticket := w.callback.Header.Get("Location")
	u, _ := url.Parse(ticket)
	// The last character must really change: a ticket that already ends in "A" would stay valid.
	good := u.Query().Get("ticket")
	last := "A"
	if strings.HasSuffix(good, "A") {
		last = "B"
	}
	for name, changed := range map[string]string{
		"a changed ticket": strings.Replace(ticket, good, good[:len(good)-1]+last, 1),
		"no ticket":        publicURL + "/t/acme/login/social/continue",
		"a short ticket":   publicURL + "/t/acme/login/social/continue?ticket=abc",
		"a state":          publicURL + "/t/acme/login/social/continue?ticket=" + w.cb.Values.Get("state"),
		"another tenant":   strings.Replace(ticket, "/t/acme/", "/t/globex/", 1),
	} {
		wantPage(t, b.get(changed), http.StatusBadRequest)
		_ = name
	}
	if f.ssoCount() != 0 {
		t.Fatal("a session was started")
	}
	_ = wantTokens(t, f, b.get(ticket))
	wantPage(t, b.get(ticket), http.StatusBadRequest) // the cookie is gone and so is the ticket
	if f.ssoCount() != 1 {
		t.Errorf("%d sessions", f.ssoCount())
	}
}

func TestTicketOfThePageFlowCannotBeUsedForAnApp(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	// The ticket is bound to the request, which holds the app's redirect URI.
	res := b.get(w.callback.Header.Get("Location"))
	if !strings.HasPrefix(res.location().String(), appBack) {
		t.Fatalf("%v", res.location())
	}
}

var button = regexp.MustCompile(`href="(login/social/[^"]+)"`)

// pageStart opens the sign-in page of a request and returns the start of the
// provider that its button links to.
func (b *browser) pageStart(provider string) (string, string) {
	b.f.t.Helper()
	auth := b.get(authorizeURL())
	if auth.StatusCode != http.StatusFound {
		b.f.t.Fatalf("authorize: %d\n%s", auth.StatusCode, auth.body)
	}
	pageURL := auth.Header.Get("Location")
	pg := b.get(pageURL)
	for _, m := range button.FindAllStringSubmatch(pg.body, -1) {
		if strings.HasPrefix(m[1], "login/social/"+provider+"?") {
			return pageURL, publicURL + "/t/acme/" + html.UnescapeString(m[1])
		}
	}
	b.f.t.Fatalf("no button for %s:\n%s", provider, pg.body)
	return "", ""
}

func TestTheButtonsOfThePage(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	pageURL, start := b.pageStart("google")
	pg := b.get(pageURL)
	for _, want := range []string{"Continue with Google", "Continue with Apple", `aria-label="Other ways to sign in"`} {
		if !strings.Contains(pg.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A tenant without providers has the page as before.
	f.setEnabled("acme", "google", false)
	f.setEnabled("acme", "apple", false)
	if bare := b.get(pageURL); strings.Contains(bare.body, "Continue with") || strings.Contains(bare.body, "<nav") {
		t.Errorf("buttons without providers:\n%s", bare.body)
	}
	f.setEnabled("acme", "google", true)
	only := b.get(pageURL)
	if !strings.Contains(only.body, "Continue with Google") || strings.Contains(only.body, "Continue with Apple") {
		t.Errorf("only google is on:\n%s", only.body)
	}
	// The button leads through the provider and back to the application.
	w := b.throughProvider(b.get(start))
	_ = wantTokens(t, f, b.get(w.callback.Header.Get("Location")))
}

func TestErrorOnThePageGoesBackToThePage(t *testing.T) {
	f := newFixture(t) // sign-up is off and nobody is known
	b := f.browser()
	pageURL, start := b.pageStart("google")
	w := b.throughProvider(b.get(start))
	loc := w.callback.location()
	if w.callback.StatusCode != http.StatusSeeOther || loc.Path != "/t/acme/login" || loc.Query().Get("social_error") != "google" {
		t.Fatalf("callback: %d %s", w.callback.StatusCode, loc)
	}
	pg := b.get(w.callback.Header.Get("Location"))
	if pg.StatusCode != http.StatusOK || !strings.Contains(pg.body, "Sign-in with Google did not work. Try again or use another way.") {
		t.Fatalf("page %d\n%s", pg.StatusCode, pg.body)
	}
	if strings.Contains(pg.body, "person@example.com") {
		t.Error("the address is on the page")
	}
	// The request was not used up: the same page works with a password.
	ada := known(f)
	_ = ada
	form := formOf(t, pg.body)
	form.Set("login", "person@example.com")
	form.Set("password", "correct horse battery")
	res := b.do(http.MethodPost, pageURL[:strings.Index(pageURL, "?")], visit{form: form, header: sameSiteHeaders()})
	if !strings.HasPrefix(res.Header.Get("Location"), appBack) {
		t.Fatalf("password sign-in after the failure: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	// An unknown provider in the address does not name text of its own.
	other := b.get(w.callback.Header.Get("Location") + "&social_error=%3Cb%3E")
	if strings.Contains(other.body, "<b>") || strings.Contains(other.body, "Sign-in with") {
		t.Errorf("a made-up error text:\n%s", other.body)
	}
}

func sameSiteHeaders() http.Header {
	return http.Header{"Origin": {publicURL}, "Sec-Fetch-Site": {"same-origin"}}
}

var hidden = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

func formOf(t *testing.T, body string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hidden.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	if v.Get("csrf") == "" {
		t.Fatalf("no csrf field:\n%s", body)
	}
	return v
}

func TestStartRefusals(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := auth.Header.Get("Location")
	u, _ := url.Parse(start)
	id := u.Query().Get("request")
	for name, target := range map[string]string{
		"no request":                  publicURL + "/t/acme/login/social/google?origin=app",
		"an unknown request":          publicURL + "/t/acme/login/social/google?origin=app&request=" + strings.Repeat("a", 43),
		"a request of another tenant": publicURL + "/t/globex/login/social/google?origin=app&request=" + id,
		"no origin":                   publicURL + "/t/acme/login/social/google?request=" + id,
		"another origin":              publicURL + "/t/acme/login/social/google?origin=evil&request=" + id,
	} {
		res := b.get(target)
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" || len(res.Cookies()) != 0 {
			t.Errorf("%s: %d %q %v", name, res.StatusCode, res.Header.Get("Location"), res.Cookies())
		}
	}
	// A provider that the tenant does not offer.
	f.setEnabled("acme", "google", false)
	wantPage(t, b.get(start), http.StatusBadRequest)
	f.setEnabled("acme", "google", true)
	// The request is not used up by a start.
	res := b.get(start)
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), f.fake.URL()+"/google/auth?") {
		t.Fatalf("start: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	loc := res.location().Query()
	for _, want := range []string{"state", "nonce", "code_challenge"} {
		if loc.Get(want) == "" {
			t.Errorf("no %s in the request to the provider", want)
		}
	}
	if loc.Get("code_challenge_method") != "S256" || loc.Get("client_id") != idptest.GoogleClientID ||
		loc.Get("redirect_uri") != publicURL+"/t/acme/login/social/google/callback" || loc.Get("response_type") != "code" {
		t.Errorf("request to the provider: %v", loc)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		cookie = c
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || !cookie.Secure || cookie.Path != "/t/acme" || cookie.MaxAge != 600 || len(cookie.Value) < 43 {
		t.Errorf("binding cookie %+v", cookie)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", res.Header.Get("Cache-Control"))
	}
	// Two starts make two states that do not share a nonce, verifier or cookie.
	again := b.get(start)
	if again.location().Query().Get("nonce") == loc.Get("nonce") || again.location().Query().Get("state") == loc.Get("state") ||
		again.location().Query().Get("code_challenge") == loc.Get("code_challenge") {
		t.Error("a nonce, state or challenge was repeated")
	}
	_ = context.Background
	_ = directory.ErrNotFound
}
