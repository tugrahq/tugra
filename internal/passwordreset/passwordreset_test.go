package passwordreset_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/notice"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/passwordreset"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
)

var ctx = context.Background()

const (
	oldPassword = "correct horse battery"
	newPassword = "staple battery horse"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fixture struct {
	pool          *pgxpool.Pool
	queue         *mail.Queue
	mails         *mailtest.Server
	service       *passwordreset.Service
	sso           *sso.Service
	url           string
	secrets       map[string]string // backend secret by tenant
	log           *syncBuffer
	configureSMTP func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{secrets: map[string]string{}, log: &syncBuffer{}}
	logger := slog.New(slog.NewTextHandler(f.log, nil))
	pool, err := db.Open(ctx, dbtest.New(t), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f.pool = pool
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Migrate(ctx, pool))
	box, err := encrypt.New(make([]byte, 32))
	must(err)
	signing := keys.NewStore(pool, box)
	srv := httptest.NewUnstartedServer(nil)
	f.url = "http://" + srv.Listener.Addr().String()
	f.mails = mailtest.Start(t, mailtest.Options{Password: "smtp-password"})
	smtp := mail.NewStore(pool, box)
	sender := mail.Sender{RootCAs: f.mails.Roots, Resolve: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	f.queue = mail.NewQueue(mail.QueueOptions{Pool: pool, Store: smtp, Box: box, Sender: sender, PublicURL: f.url, Logger: logger})
	f.configureSMTP = func() {
		must(smtp.Put(ctx, directory.SystemTenant, mail.Settings{
			Host: mailtest.Host, Port: f.mails.Port, Username: "mailer", Password: "smtp-password", From: "no-reply@example.com",
		}.Normalized(), true))
	}
	recorder := audit.NewRecorder(pool, logger)
	recorder.Notify = notice.New(notice.Options{Pool: pool, Queue: f.queue, Logger: logger}).Observe
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	f.service, err = passwordreset.New(passwordreset.Options{
		Pool: pool, SMTP: smtp, Queue: f.queue, Limiter: limiter, Audit: recorder, ClientIP: clientip.New(nil),
		PublicURL: f.url, CSRFKeys: box.DeriveAll("reset-password-csrf"), Logger: logger,
	})
	must(err)
	t.Cleanup(f.service.Wait)
	f.sso, err = sso.NewService(pool, f.url)
	must(err)
	issuer := token.NewIssuer(signing)
	sessions := session.NewService(pool, box, issuer)
	direct := signin.NewEndpoint(pool, sessions, limiter, totp.NewStore(pool, box, limiter, logger), recorder, logger)
	srv.Config.Handler = server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: f.url, PublicKeys: signing.Public,
		Token: oauth.NewTokenEndpoint(oauth.TokenOptions{
			Pool: pool, Issuer: issuer, Sessions: sessions, Codes: oauth.NewCodes(pool), Limiter: limiter, ClientIP: clientip.New(nil),
			Audit: recorder, Logger: logger,
		}).Serve,
		SignIn: direct.Serve, SignOut: direct.SignOut, ChangePassword: direct.ChangePassword,
		PasswordReset:      direct.PasswordReset(f.service.Request),
		ForgotPasswordPage: f.service.ShowRequest, ForgotPasswordSubmit: f.service.SubmitRequest,
		ResetPasswordPage: f.service.Show, ResetPasswordSubmit: f.service.Submit,
	}, logger)
	srv.Start()
	t.Cleanup(srv.Close)
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "backend", Grants: []string{directory.GrantDirectSignIn, directory.GrantRefreshToken}}))
		f.secrets[tenant] = directory.NewSecret()
		_, err := directory.AddClientSecret(ctx, pool, tenant, "backend", f.secrets[tenant])
		must(err)
	}
	return f
}

func (f *fixture) user(t *testing.T, tenant, name string) directory.User {
	t.Helper()
	u, err := directory.CreateUser(ctx, f.pool, tenant, directory.NewUser{
		Profile: directory.Profile{Email: name + "@acme.com", Username: name}, Password: oldPassword,
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// api calls an endpoint of the direct API as the backend of the tenant.
func (f *fixture) api(t *testing.T, tenant, path string, body map[string]string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cancelled, http.MethodPost, f.url+"/t/"+tenant+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("backend", f.secrets[tenant])
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(out)
}

func (f *fixture) signIn(t *testing.T, login, password string) (int, string) {
	t.Helper()
	status, body := f.api(t, "acme", "/sign-in", map[string]string{"login": login, "password": password})
	var out struct {
		Refresh string `json:"refresh_token"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return status, out.Refresh
}

// delivered waits for the work of the requests, sends the queue and returns all
// messages that were sent so far.
func (f *fixture) delivered(t *testing.T) []mailtest.Message {
	t.Helper()
	f.service.Wait()
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	return f.mails.Messages()
}

var linkPattern = regexp.MustCompile(`http://[^\s"<>]+/reset-password\?token=[A-Za-z0-9_-]+`)

// link asks for a reset of the address and returns the link in the message.
func (f *fixture) link(t *testing.T, email string) string {
	t.Helper()
	before := len(f.delivered(t))
	if status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": email}); status != http.StatusNoContent {
		t.Fatalf("request: %d %s", status, body)
	}
	messages := f.delivered(t)
	if len(messages) != before+1 {
		t.Fatalf("%d messages, want %d", len(messages), before+1)
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(messages[before].Data)))
	if err != nil {
		t.Fatal(err)
	}
	link := linkPattern.FindString(string(decoded))
	if !strings.HasPrefix(link, f.url+"/t/acme/reset-password?") {
		t.Fatalf("no link in %s", decoded)
	}
	return link
}

type browser struct{ client *http.Client }

func newBrowser(t *testing.T) browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return browser{&http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (b browser) do(t *testing.T, method, target string, form url.Values, site string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", site)
	}
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// open follows a link as a browser does.
func (b browser) open(t *testing.T, link string) (clean string, status int, csrf string) {
	t.Helper()
	res, _ := b.do(t, http.MethodGet, link, nil, "")
	clean = res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || strings.Contains(clean, "?") || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("opening the link: %d %v", res.StatusCode, res.Header)
	}
	res, body := b.do(t, http.MethodGet, clean, nil, "")
	if m := csrfPattern.FindStringSubmatch(body); m != nil {
		csrf = m[1]
	}
	return clean, res.StatusCode, csrf
}

// reset opens the link and sends the form, and returns the status of the last
// page.
func (b browser) reset(t *testing.T, link, password string) int {
	t.Helper()
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK {
		return status
	}
	res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {password}}, "same-origin")
	return res.StatusCode
}

func (f *fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestResetEndsEverySignIn(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada := f.user(t, "acme", "ada")

	status, refresh := f.signIn(t, "ada", oldPassword)
	if status != http.StatusOK {
		t.Fatalf("sign-in: %d", status)
	}
	rec := httptest.NewRecorder()
	browserSession, err := f.sso.Establish(ctx, rec, "acme", ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, "INSERT INTO sessions (tenant_id, user_id, client_id, sso_session_id, scopes) VALUES ('acme', $1, 'backend', $2, '{openid,offline_access}')", ada.ID, browserSession.ID)

	link := f.link(t, "Ada@ACME.com")
	secret := link[strings.Index(link, "=")+1:]
	// Lock the account out, by the username and by the address.
	for _, login := range []string{"ada", "ada@acme.com"} {
		for range 6 {
			f.signIn(t, login, "wrong password")
		}
		if status, _ := f.signIn(t, login, oldPassword); status != http.StatusTooManyRequests {
			t.Fatalf("not locked out: %d", status)
		}
	}

	// Opening the link, also twice, changes nothing.
	newBrowser(t).open(t, link)
	b := newBrowser(t)
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("after opening: %d", status)
	}
	form := url.Values{"csrf": {csrf}, "password": {newPassword}}
	for name, try := range map[string]func() (*http.Response, string){
		"other site": func() (*http.Response, string) { return b.do(t, http.MethodPost, clean, form, "cross-site") },
		"no csrf": func() (*http.Response, string) {
			return b.do(t, http.MethodPost, clean, url.Values{"password": {newPassword}}, "same-origin")
		},
		"no cookie": func() (*http.Response, string) {
			return newBrowser(t).do(t, http.MethodPost, clean, form, "same-origin")
		},
	} {
		if res, _ := try(); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	// A password that is too short is refused and leaves the link usable.
	res, body := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {"short"}}, "same-origin")
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "at least 8") || !csrfPattern.MatchString(body) {
		t.Fatalf("short password: %d %s", res.StatusCode, body)
	}
	res, body = b.do(t, http.MethodPost, clean, form, "same-origin")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Password changed") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}

	if n := f.count(t, "SELECT count(*) FROM sessions WHERE ended_at IS NULL"); n != 0 {
		t.Errorf("%d client sessions are open", n)
	}
	if n := f.count(t, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL"); n != 0 {
		t.Errorf("%d sign-ins are open", n)
	}
	req, err := http.NewRequest(http.MethodPost, f.url+"/t/acme/oauth/token", strings.NewReader(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("backend", f.secrets["acme"])
	refreshed, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = refreshed.Body.Close()
	if refreshed.StatusCode != http.StatusBadRequest {
		t.Errorf("the refresh token: %d", refreshed.StatusCode)
	}
	// The lockout is gone, the old password too.
	for _, login := range []string{"ada", "ada@acme.com"} {
		if status, _ := f.signIn(t, login, newPassword); status != http.StatusOK {
			t.Errorf("sign-in of %s: %d", login, status)
		}
	}
	if status, _ := f.signIn(t, "ada", oldPassword); status != http.StatusUnauthorized {
		t.Errorf("the old password: %d", status)
	}
	// The user proved that they read the address.
	if f.count(t, "SELECT count(*) FROM users WHERE id = $1 AND email_verified", ada.ID) != 1 {
		t.Error("the address is not verified")
	}
	if status := newBrowser(t).reset(t, link, "another new password"); status != http.StatusBadRequest {
		t.Errorf("a used link: %d", status)
	}

	// The reset is told once, in a message without a link.
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	var notices []mailtest.Message
	for _, m := range f.mails.Messages() {
		if strings.Contains(m.Data, "Your password was reset") {
			notices = append(notices, m)
		}
	}
	if len(notices) != 1 || notices[0].To != "ada@acme.com" || strings.Contains(notices[0].Data, secret) || strings.Contains(notices[0].Data, "http") {
		t.Errorf("notices %+v", notices)
	}

	var events string
	if err := f.pool.QueryRow(ctx, "SELECT string_agg(row_to_json(a)::text, E'\n') FROM audit_events a").Scan(&events); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"user.password_reset_request","outcome":"success"`, `"action":"user.password_reset","outcome":"success"`} {
		if !strings.Contains(events, want) {
			t.Errorf("no event with %s", want)
		}
	}
	for _, private := range []string{secret, "ada@acme.com", newPassword} {
		if strings.Contains(events, private) || strings.Contains(f.log.String(), private) {
			t.Errorf("%q is in an event or the log", private)
		}
	}
}

func TestLinksThatDoNotWork(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	refused := func(name, link string) {
		t.Helper()
		if status := newBrowser(t).reset(t, link, newPassword); status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, status)
		}
	}
	unchanged := func(login string) {
		t.Helper()
		if status, _ := f.signIn(t, login, oldPassword); status != http.StatusOK {
			t.Errorf("%s: the password changed: %d", login, status)
		}
	}

	f.user(t, "acme", "ada")
	older, newer := f.link(t, "ada@acme.com"), f.link(t, "ada@acme.com")
	refused("replaced", older)
	refused("garbage", f.url+"/t/acme/reset-password?token=nonsense")
	refused("other tenant", strings.Replace(newer, "/t/acme/", "/t/globex/", 1))
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now()")
	refused("expired", newer)
	unchanged("ada")

	bob := f.user(t, "acme", "bob")
	link := f.link(t, "bob@acme.com")
	if _, err := directory.UpdateUser(ctx, f.pool, "acme", bob.ID, directory.Profile{Email: "robert@acme.com", Username: "bob"}); err != nil {
		t.Fatal(err)
	}
	refused("after a change of the address", link)
	// Also if the token was not ended, as on a replica of another release.
	link = f.link(t, "robert@acme.com")
	f.exec(t, "UPDATE users SET email = 'bobby@acme.com' WHERE id = $1", bob.ID)
	refused("a link to the old address", link)
	unchanged("bob")

	eve := f.user(t, "acme", "eve")
	link = f.link(t, "eve@acme.com")
	if err := directory.SetState(ctx, f.pool, "acme", eve.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	refused("suspended", link)
	if err := directory.SetState(ctx, f.pool, "acme", eve.ID, "active"); err != nil {
		t.Fatal(err)
	}
	refused("suspended and active again", link)
	unchanged("eve")

	// A new password from an administrator ends the open link.
	dan := f.user(t, "acme", "dan")
	link = f.link(t, "dan@acme.com")
	if err := directory.SetPassword(ctx, f.pool, "acme", dan.ID, "set by an administrator"); err != nil {
		t.Fatal(err)
	}
	refused("after another password change", link)
}

func TestRequestTellsNothing(t *testing.T) {
	f := newFixture(t)
	if status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": "ada@acme.com"}); status != http.StatusConflict || !strings.Contains(body, "smtp_not_configured") {
		t.Fatalf("without SMTP: %d %s", status, body)
	}
	f.configureSMTP()
	f.user(t, "acme", "ada")
	f.user(t, "globex", "gil")
	eve := f.user(t, "acme", "eve")
	gone := f.user(t, "acme", "gone")
	for id, state := range map[*directory.User]string{&eve: "suspended", &gone: "deleted"} {
		if err := directory.SetState(ctx, f.pool, "acme", id.ID, state); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "new@acme.com"}}); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		status int
		body   string
	}
	want := answer{http.StatusNoContent, ""}
	for _, email := range []string{"nobody@acme.com", "eve@acme.com", "gone@acme.com", "new@acme.com", "gil@acme.com"} {
		status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": email})
		if (answer{status, body}) != want {
			t.Errorf("%s: %d %s", email, status, body)
		}
	}
	if n := len(f.delivered(t)); n != 0 {
		t.Fatalf("%d messages to users who may not reset", n)
	}

	// The answer does not wait for the account to be looked up.
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "LOCK TABLE users IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	if status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": "ada@acme.com"}); (answer{status, body}) != want {
		t.Errorf("a user who exists: %d %s", status, body)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(f.delivered(t)); n != 1 {
		t.Fatalf("%d messages, want 1", n)
	}

	for _, bad := range []string{"", "ada", "not an address@"} {
		if status, _ := f.api(t, "acme", "/password-reset", map[string]string{"email": bad}); status != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, status)
		}
	}
	if status, _ := f.api(t, "acme", "/password-reset", map[string]string{"email": "ada@acme.com", "ip": "here"}); status != http.StatusBadRequest {
		t.Errorf("a bad ip: %d", status)
	}
	f.secrets["acme"] = "wrong"
	if status, _ := f.api(t, "acme", "/password-reset", map[string]string{"email": "ada@acme.com"}); status != http.StatusUnauthorized {
		t.Errorf("a wrong secret: %d", status)
	}
}

func TestRateLimit(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	f.user(t, "acme", "ada")
	for _, email := range []string{"ada@acme.com", "nobody@acme.com"} {
		for i := range 4 {
			want := http.StatusNoContent
			if i == 3 {
				want = http.StatusTooManyRequests
			}
			if status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": email}); status != want {
				t.Errorf("%s, request %d: %d %s", email, i+1, status, body)
			}
		}
	}
	if n := len(f.delivered(t)); n != 3 {
		t.Errorf("%d messages, want 3", n)
	}
	// Reset requests do not lock anybody out of signing in.
	if status, _ := f.signIn(t, "ada@acme.com", oldPassword); status != http.StatusOK {
		t.Errorf("sign-in: %d", status)
	}
}

func TestForgotPage(t *testing.T) {
	f := newFixture(t)
	page := f.url + "/t/acme/forgot-password"
	b := newBrowser(t)
	if res, _ := b.do(t, http.MethodGet, page, nil, ""); res.StatusCode != http.StatusNotFound || f.service.Available(ctx, "acme") {
		t.Errorf("without SMTP: %d", res.StatusCode)
	}
	f.configureSMTP()
	f.user(t, "acme", "ada")
	res, body := b.do(t, http.MethodGet, page, nil, "")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `name="email"`) || !f.service.Available(ctx, "acme") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if res, _ := b.do(t, http.MethodPost, page, url.Values{"email": {"ada@acme.com"}}, "cross-site"); res.StatusCode != http.StatusForbidden {
		t.Errorf("another site: %d", res.StatusCode)
	}
	if res, _ := b.do(t, http.MethodPost, page, url.Values{"email": {"ada"}}, "same-origin"); res.StatusCode != http.StatusBadRequest {
		t.Errorf("not an address: %d", res.StatusCode)
	}
	known, knownBody := b.do(t, http.MethodPost, page, url.Values{"email": {"ada@acme.com"}}, "same-origin")
	unknown, unknownBody := b.do(t, http.MethodPost, page, url.Values{"email": {"nobody@acme.com"}}, "same-origin")
	if known.StatusCode != http.StatusOK || unknown.StatusCode != http.StatusOK || knownBody != unknownBody {
		t.Errorf("answers differ: %d %d %s %s", known.StatusCode, unknown.StatusCode, knownBody, unknownBody)
	}
	if n := len(f.delivered(t)); n != 1 {
		t.Errorf("%d messages, want 1", n)
	}
}

// A reset that was done is not undone by a lockout that cannot be cleared; the
// failure is logged with the tenant.
func TestResetLogsALockoutThatCannotBeCleared(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	f.user(t, "acme", "ada")
	link := f.link(t, "ada@acme.com")
	f.signIn(t, "ada", "wrong password")
	f.exec(t, `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_delete BEFORE DELETE ON rate_limits FOR EACH ROW EXECUTE FUNCTION refuse_delete()`)
	if status := newBrowser(t).reset(t, link, "a brand new long password"); status != http.StatusOK {
		t.Fatalf("reset: %d", status)
	}
	if logs := f.log.String(); !strings.Contains(logs, "cannot clear the sign-in lockout") || !strings.Contains(logs, "tenant=acme") {
		t.Errorf("logs: %s", logs)
	}
}

// A link that cannot be queued is logged with the tenant and tells the user
// nothing.
func TestRequestLogsALinkThatCannotBeQueued(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	f.user(t, "acme", "ada")
	f.exec(t, `
		CREATE FUNCTION refuse_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_insert BEFORE INSERT ON email_queue FOR EACH ROW EXECUTE FUNCTION refuse_insert()`)
	if status, body := f.api(t, "acme", "/password-reset", map[string]string{"email": "ada@acme.com"}); status != http.StatusNoContent {
		t.Fatalf("request: %d %s", status, body)
	}
	f.service.Wait()
	if logs := f.log.String(); !strings.Contains(logs, "cannot send a password reset link") || !strings.Contains(logs, "tenant=acme") {
		t.Errorf("logs: %s", logs)
	}
}

// A failure of the pages is logged with the tenant and shows no detail.
func TestPagesLogAFailureWithTheTenant(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	f.user(t, "acme", "ada")
	link := f.link(t, "ada@acme.com")
	f.exec(t, `CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)

	f.exec(t, `CREATE TRIGGER refuse BEFORE UPDATE ON users FOR EACH ROW EXECUTE FUNCTION refuse()`)
	if status := newBrowser(t).reset(t, link, "a brand new long password"); status != http.StatusInternalServerError {
		t.Fatalf("reset: %d", status)
	}
	if logs := f.log.String(); !strings.Contains(logs, "cannot set a password through a link") || !strings.Contains(logs, "tenant=acme") {
		t.Errorf("logs: %s", logs)
	}

	f.exec(t, `CREATE TRIGGER refuse BEFORE INSERT ON rate_limits FOR EACH ROW EXECUTE FUNCTION refuse()`)
	res, body := newBrowser(t).do(t, http.MethodPost, f.url+"/t/acme/forgot-password", url.Values{"email": {"ada@acme.com"}}, "same-origin")
	if res.StatusCode != http.StatusInternalServerError || strings.Contains(body, "refused") {
		t.Fatalf("forgot: %d %s", res.StatusCode, body)
	}
	if logs := f.log.String(); !strings.Contains(logs, "cannot reset a password") || !strings.Contains(logs, "tenant=acme") {
		t.Errorf("logs: %s", logs)
	}
}

// A user whose password is held by a directory (LDAP) does not get a link that
// would give the account a local password beside it.
func TestNoLinkForAUserOfTheDirectory(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	lin, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "lin@acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", lin.ID, "active"); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.LinkIdentity(ctx, f.pool, "acme", lin.ID, directory.SocialClaims{Provider: directory.ProviderLDAP, Subject: "uuid-1", Email: "lin@acme.com", EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if status, _ := f.api(t, "acme", "/password-reset", map[string]string{"email": "lin@acme.com"}); status != http.StatusNoContent {
		t.Fatalf("status %d", status)
	}
	if n := len(f.delivered(t)); n != 0 {
		t.Fatalf("%d messages to a user of the directory", n)
	}
}
