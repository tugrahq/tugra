package login_test

import (
	"log/slog"
	"net/http/httptest"

	"context"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/passkey"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

var passkeyOptions = regexp.MustCompile(`(?s)<script type="application/json" id="passkey-options">(.*?)</script>`)

// startPasskey presses "Add a passkey" and returns the page with the ceremony.
func (f *fixture) startPasskey(t *testing.T, cookie *http.Cookie, name string, mods ...func(url.Values)) response {
	t.Helper()
	form := url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "add_passkey": {"1"}, "password": {password}, "passkey_name": {name}}
	for _, m := range mods {
		m(form)
	}
	return f.homePost(t, cookie, form)
}

// finishPasskey answers the ceremony page as the script of the page does.
func (f *fixture) finishPasskey(t *testing.T, cookie *http.Cookie, ceremony response, a *passkeytest.Authenticator) response {
	t.Helper()
	m := passkeyOptions.FindStringSubmatch(ceremony.body)
	if m == nil {
		t.Fatalf("no options in the page:\n%s", ceremony.body)
	}
	form := accountForm(t, ceremony.body)
	form.Set("response", string(a.Create([]byte(html.UnescapeString(m[1])))))
	return f.homePost(t, cookie, form)
}

func TestAccountPageAddsAndRemovesAPasskey(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	if res := f.homePage(t, cookie); !strings.Contains(res.body, "<h2>Passkeys</h2>") || !strings.Contains(res.body, "You have no passkey.") {
		t.Fatalf("no passkey section:\n%s", res.body)
	}
	start := f.startPasskey(t, cookie, "My laptop")
	if start.StatusCode != http.StatusOK || !strings.Contains(start.body, `id="passkey-form"`) || !strings.Contains(start.body, `data-mode="create"`) {
		t.Fatalf("ceremony page: %d\n%s", start.StatusCode, start.body)
	}
	// The page may run its own script and no other, and the browser feature is on for it.
	csp := start.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'sha256-") || strings.Contains(csp, "unsafe") || strings.Count(start.body, "<script") != 2 {
		t.Errorf("policy %q, %d script elements", csp, strings.Count(start.body, "<script"))
	}
	if !strings.Contains(start.Header.Get("Permissions-Policy"), "publickey-credentials-create=(self)") {
		t.Errorf("Permissions-Policy %q", start.Header.Get("Permissions-Policy"))
	}
	a := passkeytest.New(publicURL)
	done := f.finishPasskey(t, cookie, start, a)
	if done.StatusCode != http.StatusOK || !strings.Contains(done.body, "The passkey is added.") || !strings.Contains(done.body, "My laptop, added") || !strings.Contains(done.body, "never used") {
		t.Fatalf("after the response: %d\n%s", done.StatusCode, done.body)
	}
	if n := f.count(t, `SELECT count(*) FROM passkeys WHERE user_id = $1`, f.ada.ID); n != 1 {
		t.Fatalf("%d passkeys", n)
	}
	if got := f.auditOf(t, "passkey.register", audit.Success); len(got) != 1 || got[0].Details["self"] != true || got[0].Details["via"] != "account" || got[0].Target.Type != "passkey" {
		t.Errorf("audit: %+v", got)
	}
	// The row has no secret and the page shows no key material or credential id.
	if strings.Contains(done.body, string(a.ID)) {
		t.Error("the page shows the credential id")
	}

	// A remove button for it, which needs the password.
	id := regexp.MustCompile(`name="remove_passkey" value="([0-9a-f-]+)"`).FindStringSubmatch(done.body)
	if id == nil {
		t.Fatalf("no remove button:\n%s", done.body)
	}
	csrf := csrfOf(t, done.body)
	wrong := f.homePost(t, cookie, url.Values{"csrf": {csrf}, "remove_passkey": {id[1]}, "password": {"not the password"}})
	if wrong.StatusCode != http.StatusUnauthorized || f.count(t, `SELECT count(*) FROM passkeys`) != 1 {
		t.Errorf("wrong password: %d", wrong.StatusCode)
	}
	gone := f.homePost(t, cookie, url.Values{"csrf": {csrf}, "remove_passkey": {id[1]}, "password": {password}})
	if gone.StatusCode != http.StatusOK || !strings.Contains(gone.body, "The passkey is removed.") || f.count(t, `SELECT count(*) FROM passkeys`) != 0 {
		t.Errorf("remove: %d\n%s", gone.StatusCode, gone.body)
	}
	if got := f.auditOf(t, "passkey.remove", audit.Success); len(got) != 1 || got[0].Details["self"] != true {
		t.Errorf("audit of the removal: %+v", got)
	}
	again := f.homePost(t, cookie, url.Values{"csrf": {csrf}, "remove_passkey": {id[1]}, "password": {password}})
	if again.StatusCode != http.StatusNotFound {
		t.Errorf("remove twice: %d", again.StatusCode)
	}
	junk := f.homePost(t, cookie, url.Values{"csrf": {csrf}, "remove_passkey": {"not-a-uuid"}, "password": {password}})
	if junk.StatusCode != http.StatusNotFound {
		t.Errorf("remove junk: %d", junk.StatusCode)
	}
}

func TestAddingAPasskeyNeedsThePassword(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	res := f.startPasskey(t, cookie, "x", func(v url.Values) { v.Set("password", "not the password") })
	if res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, "passkey-options") {
		t.Errorf("wrong password: %d", res.StatusCode)
	}
	res = f.startPasskey(t, cookie, "x", func(v url.Values) { v.Del("password") })
	if res.StatusCode != http.StatusUnauthorized || strings.Contains(res.body, "passkey-options") {
		t.Errorf("no password: %d", res.StatusCode)
	}
	if got := f.auditOf(t, "passkey.register", audit.Failure); len(got) != 2 {
		t.Errorf("audit: %+v", got)
	}
}

func TestPasskeyRegistrationIsBoundToTheSessionAndTheForm(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	// Not from the site.
	form := url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "add_passkey": {"1"}, "password": {password}}
	foreign := f.homePost(t, cookie, form, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") })
	if foreign.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site: %d", foreign.StatusCode)
	}
	// With the token of another session.
	other := f.browser(t)
	token := csrfOf(t, f.homePage(t, other).body)
	forged := f.homePost(t, cookie, url.Values{"csrf": {token}, "add_passkey": {"1"}, "password": {password}})
	if forged.StatusCode != http.StatusForbidden || strings.Contains(forged.body, "passkey-options") {
		t.Errorf("token of another session: %d", forged.StatusCode)
	}
	// A response that was not made for the ceremony, or for no ceremony.
	start := f.startPasskey(t, cookie, "x")
	bad := passkeytest.New(publicURL)
	bad.Origin = "https://evil.example.com"
	if res := f.finishPasskey(t, cookie, start, bad); res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, "Nothing was saved") {
		t.Errorf("wrong origin: %d\n%s", res.StatusCode, res.body)
	}
	if res := f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, f.homePage(t, cookie).body)}, "finish_passkey": {"1"}, "ceremony": {"x"}, "response": {"{}"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown ceremony: %d", res.StatusCode)
	}
	if f.count(t, `SELECT count(*) FROM passkeys`) != 0 {
		t.Error("a passkey was kept")
	}
	if got := f.auditOf(t, "passkey.register", audit.Failure); len(got) != 2 || got[0].Details["reason"] != "invalid_ceremony" {
		t.Errorf("audit: %+v", got)
	}
}

func TestAPasskeyNameCannotBreakOutOfThePage(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `UPDATE users SET name = $1 WHERE id = $2`, `</script><img src=x onerror=alert(1)>`, f.ada.ID)
	cookie := f.browser(t)
	res := f.startPasskey(t, cookie, `"><b>name</b>`)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	if strings.Contains(res.body, "</script><img") || strings.Contains(res.body, "<b>name") || strings.Count(res.body, "<script") != 2 {
		t.Errorf("markup got through:\n%s", res.body)
	}
	m := passkeyOptions.FindStringSubmatch(res.body)
	if m == nil || strings.ContainsAny(m[1], "<>&") {
		t.Errorf("options hold markup characters: %v", m)
	}
}

func TestAPasskeyDoesNotExistWithoutTheStore(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	f.exec(t, `INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, '\x01', 'id.example.com', 'k', '{}')`, f.ada.ID)
	// Another user's passkey is not shown to ada, and cannot be removed by her.
	var other pgtype.UUID
	if err := f.pool.QueryRow(t.Context(), `SELECT id FROM users WHERE tenant_id = 'acme' AND email = 'sam@acme.com'`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, '\x02', 'id.example.com', 'theirs', '{}')`, other)
	page := f.homePage(t, cookie)
	if strings.Contains(page.body, "theirs") {
		t.Error("a passkey of another user is shown")
	}
	var id string
	if err := f.pool.QueryRow(t.Context(), `SELECT id::text FROM passkeys WHERE name = 'theirs'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	res := f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, page.body)}, "remove_passkey": {id}, "password": {password}})
	if res.StatusCode != http.StatusNotFound || f.count(t, `SELECT count(*) FROM passkeys WHERE name = 'theirs'`) != 1 {
		t.Errorf("remove of another user's passkey: %d", res.StatusCode)
	}
}

func TestTheLimitOfPasskeysIsShown(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	for i := range 10 {
		f.exec(t, `INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, $2, 'id.example.com', 'k', '{}')`, f.ada.ID, []byte{byte(i + 1)})
	}
	page := f.homePage(t, cookie)
	if !strings.Contains(page.body, "most passkeys that are allowed") || strings.Contains(page.body, `name="add_passkey"`) {
		t.Errorf("limit not shown:\n%s", page.body)
	}
	res := f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, page.body)}, "add_passkey": {"1"}, "password": {password}})
	if res.StatusCode != http.StatusConflict || strings.Contains(res.body, "passkey-options") {
		t.Errorf("over the limit: %d", res.StatusCode)
	}
}

func TestFinishingAPasskeyRefusesTheSameKeyAndTheLimit(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	a := passkeytest.New(publicURL)
	if res := f.finishPasskey(t, cookie, f.startPasskey(t, cookie, "one"), a); res.StatusCode != http.StatusOK {
		t.Fatalf("first: %d", res.StatusCode)
	}
	// The same authenticator key is not registered twice.
	again := f.startPasskey(t, cookie, "two")
	if again.StatusCode != http.StatusOK {
		t.Fatalf("start: %d", again.StatusCode)
	}
	if res := f.finishPasskey(t, cookie, again, a); res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusConflict {
		t.Errorf("the same key twice: %d", res.StatusCode)
	}
	if f.count(t, `SELECT count(*) FROM passkeys`) != 1 {
		t.Error("a second row for the same key")
	}
	// A ceremony that was started with room is refused when the limit is reached meanwhile.
	start := f.startPasskey(t, cookie, "late")
	for i := range 9 {
		f.exec(t, `INSERT INTO passkeys (tenant_id, user_id, credential_id, rp_id, name, credential) VALUES ('acme', $1, $2, 'id.example.com', 'k', '{}')`, f.ada.ID, []byte{byte(i + 50)})
	}
	if res := f.finishPasskey(t, cookie, start, passkeytest.New(publicURL)); res.StatusCode != http.StatusConflict || !strings.Contains(res.body, "most passkeys") {
		t.Errorf("limit at the end: %d\n%s", res.StatusCode, res.body)
	}
	if got := f.auditOf(t, "passkey.register", audit.Failure); len(got) == 0 {
		t.Error("no failure event")
	}
}

// registered gives ada a passkey, as the account page does.
func (f *fixture) registered(t *testing.T, a *passkeytest.Authenticator) {
	t.Helper()
	options, token, err := f.passkeys.Begin(bg, "acme", f.ada.ID, "ada", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.passkeys.Finish(bg, "acme", f.ada.ID, token, "Key", a.Create(options)); err != nil {
		t.Fatal(err)
	}
}

// optionsOf reads the options out of a ceremony page.
func optionsOf(t *testing.T, body string) []byte {
	t.Helper()
	m := passkeyOptions.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no options in the page:\n%s", body)
	}
	return []byte(html.UnescapeString(m[1]))
}

func TestSignInPageOffersAPasskeyAndSignsIn(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.registered(t, a)
	id := f.request(t, "acme", "")
	page := f.get(t, "acme", id)
	if !strings.Contains(page.body, "Sign in with a passkey") {
		t.Fatalf("no button:\n%s", page.body)
	}
	form := fields(t, page.body)
	form.Set("passkey_start", "1")
	start := f.post(t, "acme", form)
	if start.StatusCode != http.StatusOK || !strings.Contains(start.body, `data-mode="get"`) {
		t.Fatalf("ceremony page: %d\n%s", start.StatusCode, start.body)
	}
	if !strings.Contains(start.Header.Get("Permissions-Policy"), "publickey-credentials-get=(self)") {
		t.Errorf("Permissions-Policy %q", start.Header.Get("Permissions-Policy"))
	}
	answer := fields(t, start.body)
	answer.Set("response", string(a.Get(optionsOf(t, start.body))))
	done := f.post(t, "acme", answer)
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil {
		t.Fatalf("sign-in: %d\n%s", done.StatusCode, done.body)
	}
	if got := f.completed(); len(got) != 1 || got[0].User.ID != f.ada.ID {
		t.Fatalf("continued %v", got)
	}
	var amr []string
	if err := f.pool.QueryRow(bg, `SELECT amr FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&amr); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(amr, []string{"hwk", "user", "mfa"}) {
		t.Errorf("amr %v", amr)
	}
	if len(f.auditOf(t, "passkey.sign_in", audit.Success)) != 1 {
		t.Error("not audited")
	}
	// The ceremony works once; another origin and a replay are refused.
	if again := f.post(t, "acme", answer); again.StatusCode == http.StatusSeeOther {
		t.Errorf("replay: %d", again.StatusCode)
	}
	id = f.request(t, "acme", "")
	form = fields(t, f.get(t, "acme", id).body)
	form.Set("passkey_start", "1")
	evil := *a
	evil.Origin = "https://evil.example.com"
	start = f.post(t, "acme", form)
	bad := fields(t, start.body)
	bad.Set("response", string(evil.Get(optionsOf(t, start.body))))
	if res := f.post(t, "acme", bad); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "The passkey did not work") {
		t.Errorf("wrong origin: %d\n%s", res.StatusCode, res.body)
	}
	if len(f.auditOf(t, "passkey.sign_in", audit.Failure)) != 1 {
		t.Errorf("failures: %d", len(f.auditOf(t, "passkey.sign_in", audit.Failure)))
	}
}

func TestPasskeyAsTheSecondStepOfThePassword(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.registered(t, a)
	s := f.password(t)
	page := f.showStep(t, s)
	if !strings.Contains(page.body, "Use a passkey") || strings.Contains(page.body, `name="code"`) {
		t.Fatalf("a user with a passkey and no app:\n%s", page.body)
	}
	start := f.submit(t, s, func() url.Values { v := pageFields(t, page.body); v.Set("action", "passkey_start"); return v }())
	if start.StatusCode != http.StatusOK || !strings.Contains(start.body, `data-mode="get"`) {
		t.Fatalf("ceremony: %d\n%s", start.StatusCode, start.body)
	}
	// Another browser cannot take the step.
	form := pageFields(t, start.body)
	form.Set("response", string(a.Get(optionsOf(t, start.body))))
	if res := f.submit(t, step{path: s.path, id: s.id}, form); res.StatusCode == http.StatusSeeOther {
		t.Fatal("a browser without the cookie finished the step")
	}
	// A passkey of another user is refused; the step stays.
	other := passkeytest.New(publicURL)
	bad := pageFields(t, start.body)
	bad.Set("response", string(other.Get(optionsOf(t, start.body))))
	if res := f.submit(t, s, bad); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a stranger's passkey: %d\n%s", res.StatusCode, res.body)
	}
	start = f.submit(t, s, func() url.Values { v := pageFields(t, page.body); v.Set("action", "passkey_start"); return v }())
	form = pageFields(t, start.body)
	form.Set("response", string(a.Get(optionsOf(t, start.body))))
	done := f.submit(t, s, form)
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	var amr []string
	if err := f.pool.QueryRow(bg, `SELECT amr FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&amr); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(amr, []string{"pwd", "hwk", "user", "mfa"}) {
		t.Errorf("amr %v", amr)
	}
}

func TestPasskeyWithoutVerificationIsFollowedByACode(t *testing.T) {
	f := newFixture(t)
	secret := f.withFactor(t)
	a := passkeytest.New(publicURL)
	a.Flags = 0
	f.registered(t, a)
	id := f.request(t, "acme", "")
	form := fields(t, f.get(t, "acme", id).body)
	form.Set("passkey_start", "1")
	start := f.post(t, "acme", form)
	answer := fields(t, start.body)
	answer.Set("response", string(a.Get(optionsOf(t, start.body))))
	res := f.post(t, "acme", answer)
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Path != "/t/acme/login/mfa" {
		t.Fatalf("%d %q\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
	s := step{path: loc.Path, id: loc.Query().Get("step"), cookies: res.Cookies()}
	page := f.showStep(t, s)
	if strings.Contains(page.body, "Use a passkey") || !strings.Contains(page.body, `name="code"`) {
		t.Fatalf("a passkey after a passkey:\n%s", page.body)
	}
	// The passkey cannot answer for itself.
	v := pageFields(t, page.body)
	v.Set("action", "passkey_start")
	if r := f.submit(t, s, v); r.StatusCode == http.StatusOK && strings.Contains(r.body, `data-mode="get"`) {
		t.Error("a passkey ceremony after a passkey")
	}
	form = pageFields(t, page.body)
	form.Set("code", totpCode(t, secret, 0))
	done := f.submit(t, s, form)
	if done.StatusCode != http.StatusSeeOther || ssoCookie(done) == nil {
		t.Fatalf("%d\n%s", done.StatusCode, done.body)
	}
	var amr []string
	if err := f.pool.QueryRow(bg, `SELECT amr FROM sso_sessions ORDER BY created_at DESC LIMIT 1`).Scan(&amr); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(amr, []string{"hwk", "otp", "mfa"}) {
		t.Errorf("amr %v", amr)
	}
}

var bg = context.Background()

func TestTheLastWayToSignInStaysOnTheAccountPage(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	f.registered(t, passkeytest.New(publicURL))
	if _, err := f.pool.Exec(bg, `UPDATE users SET password_hash = NULL WHERE id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	page := f.homePage(t, cookie)
	id := regexp.MustCompile(`name="remove_passkey" value="([0-9a-f-]+)"`).FindStringSubmatch(page.body)
	if id == nil {
		t.Fatalf("no remove button:\n%s", page.body)
	}
	res := f.homePost(t, cookie, url.Values{"csrf": {csrfOf(t, page.body)}, "remove_passkey": {id[1]}})
	if res.StatusCode != http.StatusConflict || !strings.Contains(res.body, "only way to sign in") || f.count(t, `SELECT count(*) FROM passkeys`) != 1 {
		t.Errorf("%d\n%s", res.StatusCode, res.body)
	}
	if got := f.auditOf(t, "passkey.remove", audit.Failure); len(got) != 1 || got[0].Details["reason"] != "last_sign_in_method" {
		t.Errorf("audit: %+v", got)
	}
}

func TestSecondStepRefusesAPasskeyThatTheUserDoesNotHave(t *testing.T) {
	f := newFixture(t)
	f.withFactor(t)
	s := f.password(t)
	page := f.showStep(t, s)
	if strings.Contains(page.body, "Use a passkey") {
		t.Fatalf("a passkey is offered to a user without one:\n%s", page.body)
	}
	v := pageFields(t, page.body)
	v.Set("action", "passkey_start")
	if r := f.submit(t, s, v); strings.Contains(r.body, `data-mode="get"`) {
		t.Errorf("a ceremony for a user without a passkey: %d", r.StatusCode)
	}
	v.Set("action", "passkey")
	v.Set("ceremony", "nope")
	v.Set("response", "{}")
	if r := f.submit(t, s, v); r.StatusCode == http.StatusSeeOther {
		t.Errorf("an answer without a ceremony: %d", r.StatusCode)
	}
}

// A replica whose passkey store lost its database answers with a generic error
// at every step of a passkey sign-in, and starts no session.
func TestPasskeyStepsWithoutADatabaseAreAGenericError(t *testing.T) {
	f := newFixture(t)
	closed := newPool(t)
	closed.Close()
	dead, err := passkey.NewStore(closed, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	keys := [][]byte{[]byte("0123456789abcdef0123456789abcdef")}
	second := login.NewSecondFactor(login.SecondOptions{
		Pool: f.pool, Factors: f.factors, Steps: onetime.New(f.pool), SSO: f.sso, Audit: audit.NewRecorder(f.pool, logger),
		Passkeys: dead, PublicURL: publicURL, CSRFKeys: keys, Logger: logger,
	})
	pages := login.NewPages(login.Options{
		Pool: f.pool, Second: second, Store: f.store, Authenticator: f.auth, SSO: f.sso, Audit: audit.NewRecorder(f.pool, logger),
		Passkeys: dead, ClientIP: clientip.New(nil), PublicURL: publicURL, CSRFKeys: keys, Logger: logger,
		Continue: func(http.ResponseWriter, *http.Request, login.Completed) { t.Error("continued") },
	})
	id := f.request(t, "acme", "")
	page := httptest.NewRecorder()
	pages.Show(page, httptest.NewRequest(http.MethodGet, "/t/acme/login?request="+id, nil), "acme", publicURL+"/t/acme")
	form := fields(t, page.Body.String())
	post := func(h func(http.ResponseWriter, *http.Request, string, string), form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/t/acme/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h(w, r, "acme", publicURL+"/t/acme")
		return w
	}
	form.Set("passkey_start", "1")
	if w := post(pages.Submit, form); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "data-mode") {
		t.Errorf("start: %d", w.Code)
	}
	form.Del("passkey_start")
	form.Set("passkey_finish", "1")
	form.Set("ceremony", "x")
	form.Set("response", "{}")
	if w := post(pages.Submit, form); w.Code < 400 || w.Header().Get("Location") != "" {
		t.Errorf("finish: %d", w.Code)
	}
}

func TestPasskeyPagesCountAttemptsPerAddress(t *testing.T) {
	f := newFixture(t)
	f.registered(t, passkeytest.New(publicURL))
	id := f.request(t, "acme", "")
	form := fields(t, f.get(t, "acme", id).body)
	form.Set("passkey_start", "1")
	var last response
	for range 125 {
		if last = f.post(t, "acme", form); last.StatusCode == http.StatusTooManyRequests {
			break
		}
	}
	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("Retry-After") == "" {
		t.Errorf("no limit on the starts: %d", last.StatusCode)
	}
}

// A passkey whose counter went back is refused on the page and at the second
// step, with a warning in the log and an audit event that says why.
func TestAClonedPasskeyIsRefusedOnThePages(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.registered(t, a)
	if _, err := f.pool.Exec(bg, `UPDATE passkeys SET sign_count = 50`); err != nil {
		t.Fatal(err)
	}
	a.Count = 3
	id := f.request(t, "acme", "")
	form := fields(t, f.get(t, "acme", id).body)
	form.Set("passkey_start", "1")
	start := f.post(t, "acme", form)
	answer := fields(t, start.body)
	answer.Set("response", string(a.Get(optionsOf(t, start.body))))
	if res := f.post(t, "acme", answer); res.StatusCode != http.StatusUnauthorized || ssoCookie(res) != nil {
		t.Errorf("sign-in: %d", res.StatusCode)
	}
	// The second step.
	s := f.password(t)
	page := f.showStep(t, s)
	v := pageFields(t, page.body)
	v.Set("action", "passkey_start")
	start = f.submit(t, s, v)
	form = pageFields(t, start.body)
	form.Set("response", string(a.Get(optionsOf(t, start.body))))
	if res := f.submit(t, s, form); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "The passkey did not work") {
		t.Errorf("second step: %d", res.StatusCode)
	}
	var cloned bool
	if err := f.pool.QueryRow(bg, `SELECT clone_warning FROM passkeys`).Scan(&cloned); err != nil || !cloned {
		t.Errorf("clone_warning %v %v", cloned, err)
	}
	var n int
	if err := f.pool.QueryRow(bg, `SELECT count(*) FROM audit_events WHERE action = 'passkey.sign_in' AND outcome = 'failure' AND details->>'reason' = 'cloned'`).Scan(&n); err != nil || n != 2 {
		t.Errorf("audit: %d %v", n, err)
	}
}

// A user who is suspended after the passkey was chosen does not get in.
func TestASuspendedUserDoesNotSignInWithAPasskey(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.registered(t, a)
	id := f.request(t, "acme", "")
	form := fields(t, f.get(t, "acme", id).body)
	form.Set("passkey_start", "1")
	start := f.post(t, "acme", form)
	if _, err := f.pool.Exec(bg, `UPDATE users SET state = 'suspended'`); err != nil {
		t.Fatal(err)
	}
	answer := fields(t, start.body)
	answer.Set("response", string(a.Get(optionsOf(t, start.body))))
	if res := f.post(t, "acme", answer); res.StatusCode != http.StatusUnauthorized || ssoCookie(res) != nil {
		t.Errorf("%d", res.StatusCode)
	}
}

// The account page cannot run a passkey ceremony in its password form: the
// recent second step of the browser stands for it.
func TestAccountPasswordChangeOfAPasskeyUserNeedsARecentSecondStep(t *testing.T) {
	f := newFixture(t)
	a := passkeytest.New(publicURL)
	f.registered(t, a)
	s := f.password(t)
	page := f.showStep(t, s)
	start := f.submit(t, s, func() url.Values { v := pageFields(t, page.body); v.Set("action", "passkey_start"); return v }())
	form := pageFields(t, start.body)
	form.Set("response", string(a.Get(optionsOf(t, start.body))))
	cookie := ssoCookie(f.submit(t, s, form))
	if cookie == nil {
		t.Fatal("no session")
	}
	if _, err := f.pool.Exec(bg, `UPDATE sso_sessions SET auth_time = auth_time - interval '1 hour'`); err != nil {
		t.Fatal(err)
	}
	if res := f.change(t, cookie, password, "another long password"); res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.body, "Sign in again") {
		t.Fatalf("an old second step: %d\n%s", res.StatusCode, res.body)
	}
	if _, err := f.pool.Exec(bg, `UPDATE sso_sessions SET auth_time = now()`); err != nil {
		t.Fatal(err)
	}
	if res := f.change(t, cookie, password, "another long password"); res.StatusCode != http.StatusOK || !f.canSignIn(t, "another long password") {
		t.Fatalf("a recent second step: %d\n%s", res.StatusCode, res.body)
	}
}
