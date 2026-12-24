package login_test

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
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
