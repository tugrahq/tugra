package social_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/totp/totptest"
)

func TestProviderTurnedOffWhileThePersonWasThere(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	_ = w
	b = f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := b.get(auth.Header.Get("Location"))
	cb, err := f.fake.Authorize(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	f.setEnabled("acme", "google", false)
	res := b.get(cb.URL + "?" + cb.Values.Encode())
	wantAppError(t, res, "access_denied")
	if f.ssoCount() != 0 {
		t.Error("a session was started")
	}
}

func TestTheSessionOfTheBrowserIsReplaced(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	_, last := b.signIn("google")
	_ = wantTokens(t, f, last)
	_, last = b.signIn("apple", "prompt", "login")
	_ = wantTokens(t, f, last)
	var open int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Errorf("%d open single sign-on sessions", open)
	}
	if _, idpName := f.ssoRow(); idpName == nil || *idpName != "apple" {
		t.Errorf("idp %v", idpName)
	}
}

func TestARequestThatTwoFlowsShare(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	startURL := auth.Header.Get("Location")
	first := b.throughProvider(b.get(startURL))
	second := f.browser()
	other := second.throughProvider(second.get(startURL))
	_ = wantTokens(t, f, b.get(first.callback.Header.Get("Location")))
	late := second.get(other.callback.Header.Get("Location"))
	wantPage(t, late, http.StatusBadRequest)
	var open int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Errorf("%d open sessions: the second flow kept one", open)
	}
}

func TestExpiredTicket(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	w := halfway(b, "google")
	f.exec(`UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'social_ticket'`)
	wantPage(t, b.get(w.callback.Header.Get("Location")), http.StatusBadRequest)
	if f.ssoCount() != 0 {
		t.Error("a session was started")
	}
}

// The error of the callback goes back to the sign-in page of a request that came
// from the page, also after a second factor that failed.
func TestSecondFactorOnThePageFlow(t *testing.T) {
	f := newFixture(t)
	known(f)
	secret := f.enrol(t, "person@example.com")
	b := f.browser()
	_, start := b.pageStart("google")
	w := b.throughProvider(b.get(start))
	step := b.get(w.callback.Header.Get("Location"))
	done := b.stepPost(step, func(v url.Values) { v.Set("code", totptest.Code(t, secret, 0)) })
	if !strings.HasPrefix(done.Header.Get("Location"), appBack+"?code=") {
		t.Fatalf("%d %s", done.StatusCode, done.Header.Get("Location"))
	}
	_ = wantTokens(t, f, done)
}

// A failure of the database is a page that says nothing, not a session.
func TestDatabaseFailure(t *testing.T) {
	f := newFixture(t)
	known(f)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", "google"))
	start := b.get(auth.Header.Get("Location"))
	cb, err := f.fake.Authorize(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	f.pool.Close()
	res := b.get(cb.URL + "?" + cb.Values.Encode())
	if res.StatusCode < 400 || res.Header.Get("Location") != "" || strings.Contains(res.body, "closed") || strings.Contains(res.body, "pool") {
		t.Fatalf("%d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
}
