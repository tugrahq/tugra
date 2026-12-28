package social_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/sso"
)

const (
	adaPassword = "correct horse battery"
	accountURL  = publicURL + "/t/acme/account"
)

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// signedInAs gives the browser a single sign-on session of the user, as a
// sign-in would.
func (b *browser) signedInAs(u directory.User) sso.Session {
	b.f.t.Helper()
	rec := httptest.NewRecorder()
	s, err := b.f.sso.Establish(context.Background(), rec, "acme", u.ID)
	if err != nil {
		b.f.t.Fatal(err)
	}
	for _, c := range rec.Result().Cookies() {
		b.jar[c.Name] = c
	}
	return s
}

// accountPost sends a form of the account page, with the token of the page.
func (b *browser) accountPost(form url.Values) reply {
	b.f.t.Helper()
	page := b.get(accountURL)
	if page.StatusCode != http.StatusOK {
		b.f.t.Fatalf("account page: %d\n%s", page.StatusCode, page.body)
	}
	m := csrfField.FindStringSubmatch(page.body)
	if m == nil {
		b.f.t.Fatalf("no csrf token on the page:\n%s", page.body)
	}
	form.Set("csrf", m[1])
	return b.do(http.MethodPost, accountURL, visit{form: form, header: http.Header{"Origin": {publicURL}, "Sec-Fetch-Site": {"same-origin"}}})
}

// linkVia posts the form that links a provider and walks the flow to the end.
// It returns the last redirect: the account page with the result.
func (b *browser) linkVia(provider string, password string) reply {
	b.f.t.Helper()
	form := url.Values{"link": {provider}}
	if password != "" {
		form.Set("password", password)
	}
	w := b.throughProvider(b.accountPost(form))
	if w.callback.StatusCode != http.StatusSeeOther {
		b.f.t.Fatalf("callback: %d\n%s", w.callback.StatusCode, w.callback.body)
	}
	return b.get(w.callback.Header.Get("Location"))
}

func wantResult(t *testing.T, res reply, result string) {
	t.Helper()
	loc := res.location()
	if res.StatusCode != http.StatusSeeOther || loc.Path != "/t/acme/account" || loc.Query().Get("link") != result {
		t.Fatalf("want the account page with %q, got %d %s\n%s", result, res.StatusCode, loc, res.body)
	}
	if len(loc.Query()) != 1 || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("redirect %s, cache control %q", loc, res.Header.Get("Cache-Control"))
	}
}

func identityRows(t *testing.T, f *fixture, u directory.User) []directory.Identity {
	t.Helper()
	list, err := directory.ListIdentities(context.Background(), f.pool, "acme", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (f *fixture) otherPerson(provider, subject, email string) {
	f.fake.SetUser(provider, idptest.User{Subject: subject, Email: email, EmailVerified: true})
}

func TestAccountPageLinksAndUnlinks(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	// The account at the provider has another address than the account here.
	f.otherPerson("google", "g-ada", "ada@gmail.example")
	b := f.browser()
	b.signedInAs(ada)

	page := b.get(accountURL)
	for _, want := range []string{"Linked accounts", "Link Google", "Link Apple", "Current password"} {
		if !strings.Contains(page.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	sessions := f.ssoCount()
	wantResult(t, b.linkVia("google", adaPassword), "linked")
	if f.ssoCount() != sessions {
		t.Error("linking started a session")
	}
	list := identityRows(t, f, ada)
	if len(list) != 1 || list[0].Provider != "google" || list[0].Email != "ada@gmail.example" {
		t.Fatalf("identities %+v", list)
	}
	if got := f.audit(t, "acme", "identity.link"); len(got) != 1 || got[0].Details["self"] != true || got[0].Details["idp"] != "google" || got[0].Actor.ID != directory.UUIDString(ada.ID) {
		t.Fatalf("audit %+v", got)
	}
	notices := 0
	for _, m := range f.inbox.Messages(t) {
		if strings.Contains(m.Data, "was linked to your account") {
			notices++
			if strings.Contains(m.Data, "g-ada") || strings.Contains(m.Data, "gmail.example") {
				t.Error("the notice names the account at the provider")
			}
		}
	}
	if notices != 1 {
		t.Errorf("%d notices of the link", notices)
	}

	// The page shows it, and offers only the other provider.
	page = b.get(accountURL + "?link=linked")
	if !strings.Contains(page.body, "Google") || !strings.Contains(page.body, "ada@gmail.example") || strings.Contains(page.body, "Link Google") || !strings.Contains(page.body, "Link Apple") {
		t.Errorf("page after the link:\n%s", page.body)
	}
	// An application can now sign the person in with it.
	_, last := f.browser().signIn("google")
	_ = wantTokens(t, f, last)

	// Unlinking needs the password.
	id := directory.UUIDString(list[0].ID)
	if res := b.accountPost(url.Values{"unlink": {id}, "password": {"wrong password!"}}); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("unlink with a wrong password: %d", res.StatusCode)
	}
	if len(identityRows(t, f, ada)) != 1 {
		t.Fatal("the identity went without the password")
	}
	res := b.accountPost(url.Values{"unlink": {id}, "password": {adaPassword}})
	if res.StatusCode != http.StatusOK || !strings.Contains(res.body, "The account is unlinked.") {
		t.Fatalf("unlink: %d\n%s", res.StatusCode, res.body)
	}
	if len(identityRows(t, f, ada)) != 0 {
		t.Error("the identity stayed")
	}
	got := successes(f.audit(t, "acme", "identity.unlink"))
	if len(got) != 1 || got[0].Details["self"] != true || got[0].Details["idp"] != "google" || got[0].Target.ID != id {
		t.Fatalf("unlink audit %+v", got)
	}
	unlinked := false
	for _, m := range f.inbox.Messages(t) {
		unlinked = unlinked || strings.Contains(m.Data, "was unlinked from your account")
	}
	if !unlinked {
		t.Error("no notice of the unlink")
	}
}

func TestLinkNeedsThePassword(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	b := f.browser()
	b.signedInAs(ada)
	for name, form := range map[string]url.Values{
		"none":  {"link": {"google"}},
		"wrong": {"link": {"google"}, "password": {"not the password"}},
	} {
		res := b.accountPost(form)
		if res.StatusCode != http.StatusUnauthorized || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d %q", name, res.StatusCode, res.Header.Get("Location"))
		}
	}
	if n := f.count("SELECT count(*) FROM one_time_tokens WHERE purpose = 'social_state'"); n != 0 {
		t.Errorf("%d states were made", n)
	}
}

func successes(events []audit.Stored) (out []audit.Stored) {
	for _, e := range events {
		if e.Outcome == "success" {
			out = append(out, e)
		}
	}
	return out
}

func (f *fixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestLinkNeedsASessionAndAProviderTheTenantOffers(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	anonymous := f.browser()
	res := anonymous.do(http.MethodPost, accountURL, visit{form: url.Values{"link": {"google"}, "csrf": {"x"}}, header: http.Header{"Origin": {publicURL}, "Sec-Fetch-Site": {"same-origin"}}})
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("Location") != "" {
		t.Errorf("no session: %d", res.StatusCode)
	}
	b := f.browser()
	b.signedInAs(ada)
	f.setEnabled("acme", "apple", false)
	for _, p := range []string{"apple", "github", ""} {
		if res := b.accountPost(url.Values{"link": {p}, "password": {adaPassword}}); res.StatusCode != http.StatusNotFound {
			t.Errorf("provider %q: %d", p, res.StatusCode)
		}
	}
	if page := b.get(accountURL); strings.Contains(page.body, "Link Apple") {
		t.Error("a provider that is off is offered")
	}
}

func TestLinkRefusesAnIdentityOfAnotherUser(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	bob := f.user("acme", directory.Profile{Email: "bob@example.com"}, adaPassword)
	f.otherPerson("google", "g-shared", "someone@gmail.example")
	bb := f.browser()
	bb.signedInAs(bob)
	wantResult(t, bb.linkVia("google", adaPassword), "linked")

	b := f.browser()
	b.signedInAs(ada)
	res := b.linkVia("google", adaPassword)
	wantResult(t, res, "taken")
	if len(identityRows(t, f, ada)) != 0 || len(identityRows(t, f, bob)) != 1 {
		t.Error("the identity moved")
	}
	page := b.get(accountURL + "?link=taken")
	if !strings.Contains(page.body, "linked to another user") || strings.Contains(page.body, "bob") {
		t.Errorf("page:\n%s", page.body)
	}
	failed := f.audit(t, "acme", "identity.link")
	last := failed[0]
	if last.Outcome != "failure" || last.Details["reason"] != "identity_taken" || last.Actor.ID != directory.UUIDString(ada.ID) {
		t.Errorf("audit %+v", last)
	}
	for _, d := range last.Details {
		if s, _ := d.(string); strings.Contains(s, directory.UUIDString(bob.ID)) {
			t.Error("the event names the other user")
		}
	}
	// The same user linking twice is told so.
	wantResult(t, bb.linkVia("google", adaPassword), "already")
}

func TestLinkOfAUserWithoutAPasswordNeedsARecentSignIn(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	f.otherPerson("google", "g-ada", "ada@gmail.example")
	f.exec(`UPDATE users SET password_hash = NULL WHERE id = $1`, ada.ID)
	b := f.browser()
	s := b.signedInAs(ada)
	f.exec(`UPDATE sso_sessions SET auth_time = now() - interval '1 hour' WHERE id = $1`, s.ID)
	if page := b.get(accountURL); strings.Contains(page.body, "Link Google") || !strings.Contains(page.body, "sign in again") {
		t.Errorf("an old session is offered the link:\n%s", page.body)
	}
	res := b.accountPost(url.Values{"link": {"google"}})
	if res.StatusCode != http.StatusUnauthorized || res.Header.Get("Location") != "" {
		t.Fatalf("old session: %d", res.StatusCode)
	}
	if got := f.audit(t, "acme", "identity.link"); len(got) != 1 || got[0].Details["reason"] != "reauth_required" {
		t.Errorf("audit %+v", got)
	}
	// A new sign-in does it, without a password.
	f.exec(`UPDATE sso_sessions SET auth_time = now() WHERE id = $1`, s.ID)
	wantResult(t, b.linkVia("google", ""), "linked")
}

func TestLinkAsksTheProviderToAskAgain(t *testing.T) {
	f := newFixture(t)
	b := f.browser()
	b.signedInAs(known(f))
	res := b.accountPost(url.Values{"link": {"google"}, "password": {adaPassword}})
	if got := res.location().Query().Get("prompt"); got != "select_account" {
		t.Errorf("prompt %q: Google keeps the account chooser", got)
	}
	f.configureOIDC(nil)
	res = b.accountPost(url.Values{"link": {corpSlug}, "password": {adaPassword}})
	if q := res.location().Query(); q.Get("prompt") != "login" || q.Get("max_age") != "0" {
		t.Errorf("generic provider: %s", q.Encode())
	}
}

// Linking asks for a new sign-in but does not check it, so a provider that
// sends no auth_time can still be linked.
func TestLinkDoesNotNeedAuthTime(t *testing.T) {
	f := newFixture(t)
	f.configureOIDC(nil)
	f.person("ada@corp.example", true)
	f.claimed(nil)
	b := f.browser()
	b.signedInAs(known(f))
	wantResult(t, b.linkVia(corpSlug, adaPassword), "linked")
}

func TestLinkNeedsTheSessionThatStartedIt(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	bob := f.user("acme", directory.Profile{Email: "bob@example.com"}, adaPassword)
	f.otherPerson("google", "g-ada", "ada@gmail.example")
	for name, other := range map[string]func(b *browser){
		"signed out":                  func(b *browser) {},
		"another session of the user": func(b *browser) { b.signedInAs(ada) },
		"the session of another user": func(b *browser) { b.signedInAs(bob) },
	} {
		t.Run(name, func(t *testing.T) {
			b := f.browser()
			b.signedInAs(ada)
			w := b.throughProvider(b.accountPost(url.Values{"link": {"google"}, "password": {adaPassword}}))
			// What the browser has by the time the last step comes: the cookie of
			// the flow, and the session that the test gives it.
			flow := map[string]*http.Cookie{}
			for k, v := range b.jar {
				if strings.Contains(k, "social") {
					flow[k] = v
				}
			}
			b.jar = flow
			other(b)
			wantResult(t, b.get(w.callback.Header.Get("Location")), "session")
			if n := len(identityRows(t, f, ada)); n != 0 {
				t.Errorf("%d identities were linked", n)
			}
		})
	}
}

func TestLinkWithAppleUsesTheCrossSitePost(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	f.fake.SetUser("apple", idptest.User{Subject: "a-ada", Email: "hidden@privaterelay.example", EmailVerified: true, PrivateEmail: true})
	b := f.browser()
	b.signedInAs(ada)
	start := b.accountPost(url.Values{"link": {"apple"}, "password": {adaPassword}})
	w := b.throughProvider(start) // the POST of Apple comes without the cookies of the browser
	if w.cb.Method != http.MethodPost {
		t.Fatalf("callback method %s", w.cb.Method)
	}
	wantResult(t, b.get(w.callback.Header.Get("Location")), "linked")
	list := identityRows(t, f, ada)
	if len(list) != 1 || list[0].Provider != "apple" {
		t.Errorf("identities %+v", list)
	}
	if got := f.audit(t, "acme", "identity.link"); len(got) != 1 || got[0].Details["private_email"] != true {
		t.Errorf("audit %+v", got)
	}
}

func TestLinkTicketIsOfTheBrowserThatStartedIt(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	b := f.browser()
	b.signedInAs(ada)
	w := b.throughProvider(b.accountPost(url.Values{"link": {"google"}, "password": {adaPassword}}))
	// A browser that has the session but not the binding cookie of the flow.
	thief := f.browser()
	thief.signedInAs(ada)
	wantPage(t, thief.get(w.callback.Header.Get("Location")), http.StatusBadRequest)
	if n := len(identityRows(t, f, ada)); n != 0 {
		t.Errorf("%d identities were linked", n)
	}
	// The ticket was not used up by that: the right browser can go on.
	wantResult(t, b.get(w.callback.Header.Get("Location")), "linked")
}

func TestLinkFailuresGoBackToTheAccountPage(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	b := f.browser()
	b.signedInAs(ada)
	f.fake.Set(idptest.NoEmail)
	// The provider refuses: the person said no there.
	start := b.accountPost(url.Values{"link": {"google"}, "password": {adaPassword}})
	cb, err := f.fake.Authorize(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	cb.Values.Del("code")
	cb.Values.Set("error", "access_denied")
	res := b.get(cb.URL + "?" + cb.Values.Encode())
	wantResult(t, res, "failed")
	if got := f.audit(t, "acme", "identity.link"); len(got) != 1 || got[0].Outcome != "failure" || got[0].Details["self"] != true {
		t.Errorf("audit %+v", got)
	}
}

func TestUnlinkRefusesTheLastWayToSignIn(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	f.otherPerson("google", "g-ada", "ada@gmail.example")
	b := f.browser()
	b.signedInAs(ada)
	wantResult(t, b.linkVia("google", adaPassword), "linked")
	f.otherPerson("apple", "a-ada", "ada@icloud.example")
	wantResult(t, b.linkVia("apple", adaPassword), "linked")
	f.exec(`UPDATE users SET password_hash = NULL WHERE id = $1`, ada.ID)
	list := identityRows(t, f, ada)
	if len(list) != 2 {
		t.Fatalf("%+v", list)
	}
	// One of two goes; the last one stays.
	res := b.accountPost(url.Values{"unlink": {directory.UUIDString(list[0].ID)}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("first unlink: %d\n%s", res.StatusCode, res.body)
	}
	res = b.accountPost(url.Values{"unlink": {directory.UUIDString(list[1].ID)}})
	if res.StatusCode != http.StatusConflict || !strings.Contains(res.body, "last way you can sign in") {
		t.Fatalf("last unlink: %d\n%s", res.StatusCode, res.body)
	}
	if n := len(identityRows(t, f, ada)); n != 1 {
		t.Errorf("%d identities left", n)
	}
	if got := successes(f.audit(t, "acme", "identity.unlink")); len(got) != 1 {
		t.Errorf("%d unlink events, the refusal leaves none", len(got))
	}
	if got := f.audit(t, "acme", "identity.unlink"); got[0].Outcome != "failure" || got[0].Details["reason"] != "last_sign_in_method" {
		t.Errorf("refusal audit %+v", got[0])
	}
}

func TestUnlinkOfAnIdentityOfSomebodyElse(t *testing.T) {
	f := newFixture(t)
	ada := known(f)
	bob := f.user("acme", directory.Profile{Email: "bob@example.com"}, adaPassword)
	f.otherPerson("google", "g-bob", "bob@gmail.example")
	bb := f.browser()
	bb.signedInAs(bob)
	wantResult(t, bb.linkVia("google", adaPassword), "linked")
	b := f.browser()
	b.signedInAs(ada)
	for _, id := range []string{directory.UUIDString(identityRows(t, f, bob)[0].ID), "not-a-uuid", ""} {
		res := b.accountPost(url.Values{"unlink": {id}, "password": {adaPassword}})
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("unlink %q: %d", id, res.StatusCode)
		}
	}
	if len(identityRows(t, f, bob)) != 1 {
		t.Error("Bob lost the identity")
	}
}

func TestLinkedAccountDoesNotChangeTheSecondFactorRule(t *testing.T) {
	// A linked identity is one more first factor. The tenant policy still
	// applies at the sign-in with it, so linking needs no code.
	f := newFixture(t)
	ada := known(f)
	f.otherPerson("google", "g-ada", "ada@gmail.example")
	b := f.browser()
	b.signedInAs(ada)
	wantResult(t, b.linkVia("google", adaPassword), "linked")
	f.exec(`UPDATE tenants SET mfa_policy = 'required' WHERE id = 'acme'`)
	_, last := f.browser().signIn("google")
	if strings.HasPrefix(last.Header.Get("Location"), appBack) {
		t.Errorf("the second factor was skipped: %s", last.Header.Get("Location"))
	}
}
