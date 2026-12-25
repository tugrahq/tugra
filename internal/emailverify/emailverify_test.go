package emailverify_test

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
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/emailverify"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/token"
)

var ctx = context.Background()

type fixture struct {
	pool          *pgxpool.Pool
	queue         *mail.Queue
	mails         *mailtest.Server
	url           string
	admin         map[string]string // management token by tenant
	log           *bytes.Buffer
	configureSMTP func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{admin: map[string]string{}, log: &bytes.Buffer{}}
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
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	service, err := emailverify.New(emailverify.Options{
		Pool: pool, SMTP: smtp, Queue: f.queue, Limiter: limiter, Audit: recorder,
		PublicURL: f.url, CSRFKeys: box.DeriveAll("verify-email-csrf"), Logger: logger,
	})
	must(err)
	srv.Config.Handler = server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: f.url, PublicKeys: signing.Public,
		API: api.New(pool, management.NewAuthenticator(pool, signing, logger), signing,
			api.Mail{Store: smtp, Limiter: limiter, Verify: service}, nil, f.url, recorder, logger).Handler(),
		VerifyEmailPage: service.Show, VerifyEmailSubmit: service.Submit,
	}, logger)
	srv.Start()
	t.Cleanup(srv.Close)
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: "admins", Permissions: directory.ManagementPermissions}))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, pool, tenant, "admin", "admins"))
		signed, err := token.NewIssuer(signing).Access(ctx, tenant, f.url+"/t/"+tenant, token.Access{Subject: "admin", Audience: "tugra", ClientID: "admin"})
		must(err)
		f.admin[tenant] = signed
	}
	return f
}

// call calls the management API of acme's administrator on a path below the
// tenant.
func (f *fixture) call(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.url+"/api/v1/tenants/acme"+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.admin["acme"])
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (f *fixture) want(t *testing.T, status int, code, method, path string, body any) map[string]any {
	t.Helper()
	got, out := f.call(t, method, path, body)
	if got != status || (code != "" && out["error"] != code) {
		t.Fatalf("%s %s: %d %v, want %d %s", method, path, got, out, status, code)
	}
	return out
}

func (f *fixture) user(t *testing.T, name string) string {
	t.Helper()
	out := f.want(t, 201, "", "POST", "/users", map[string]any{"email": name + "@acme.com", "password": userPassword})
	if out["email_verified"] != false {
		t.Fatalf("a new user: %v", out)
	}
	return out["id"].(string)
}

func (f *fixture) verified(t *testing.T, id string) bool {
	t.Helper()
	return f.want(t, 200, "", "GET", "/users/"+id, nil)["email_verified"] == true
}

var linkPattern = regexp.MustCompile(`http://[^\s"<>]+/verify-email\?token=[A-Za-z0-9_-]+`)

// send asks for a verification message and returns the link in it.
func (f *fixture) send(t *testing.T, id string) string {
	t.Helper()
	before := len(f.mails.Messages())
	f.want(t, 204, "", "POST", "/users/"+id+"/email-verification", nil)
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	messages := f.mails.Messages()
	if len(messages) != before+1 {
		t.Fatalf("%d messages, want %d", len(messages), before+1)
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(messages[before].Data)))
	if err != nil {
		t.Fatal(err)
	}
	link := linkPattern.FindString(string(decoded))
	if link == "" || !strings.HasPrefix(link, f.url+"/t/acme/verify-email?") {
		t.Fatalf("no link in %s", decoded)
	}
	return link
}

type browser struct {
	client *http.Client
}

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

// open follows a link as a browser does, and returns the address without the
// token, the status of the page and the token of its form.
func (b browser) open(t *testing.T, link string) (clean string, status int, csrf string) {
	t.Helper()
	res, _ := b.do(t, http.MethodGet, link, nil, "")
	clean = res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || strings.Contains(clean, "?") || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("opening the link: %d %v", res.StatusCode, res.Header)
	}
	res, body := b.do(t, http.MethodGet, clean, nil, "")
	if m := csrfPattern.FindStringSubmatch(body); m != nil {
		csrf = m[1]
	}
	return clean, res.StatusCode, csrf
}

// confirm opens the link and sends the form, and returns the status of the last
// page.
func (b browser) confirm(t *testing.T, link string) int {
	t.Helper()
	return b.confirmWith(t, link, url.Values{"password": {userPassword}}).StatusCode
}

// confirmWith opens the link and sends the form with the fields, and returns
// the last response. A status other than 200 of the page stops it.
func (b browser) confirmWith(t *testing.T, link string, fields url.Values) *http.Response {
	t.Helper()
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK {
		return &http.Response{StatusCode: status}
	}
	fields.Set("csrf", csrf)
	res, body := b.do(t, http.MethodPost, clean, fields, "same-origin")
	res.Header.Set("X-Test-Body", body)
	return res
}

const userPassword = "correct horse battery"

func TestLinkVerifiesOnce(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada := f.user(t, "ada")
	link := f.send(t, ada)
	token := link[strings.Index(link, "=")+1:]

	// Opening it, also twice as a mail scanner and then the user do, changes
	// nothing.
	newBrowser(t).open(t, link)
	b := newBrowser(t)
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK || csrf == "" || f.verified(t, ada) {
		t.Fatalf("after opening: %d, verified %v", status, f.verified(t, ada))
	}
	// A form of another site, a form without its token and a browser that did
	// not open the link are refused.
	for name, try := range map[string]func() (*http.Response, string){
		"other site": func() (*http.Response, string) {
			return b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}}, "cross-site")
		},
		"no csrf": func() (*http.Response, string) { return b.do(t, http.MethodPost, clean, nil, "same-origin") },
		"no cookie": func() (*http.Response, string) {
			return newBrowser(t).do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}}, "same-origin")
		},
	} {
		if res, _ := try(); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if f.verified(t, ada) {
		t.Fatal("a refused form verified the address")
	}
	res, body := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {userPassword}}, "same-origin")
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "Email address verified") || !f.verified(t, ada) {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if status := newBrowser(t).confirm(t, link); status != http.StatusBadRequest {
		t.Errorf("a used link: %d", status)
	}
	f.want(t, 409, "conflict", "POST", "/users/"+ada+"/email-verification", nil)

	var events string
	if err := f.pool.QueryRow(ctx, "SELECT string_agg(row_to_json(a)::text, E'\n') FROM audit_events a").Scan(&events); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"user.email_verify_request","outcome":"success"`, `"action":"user.email_verify","outcome":"success"`, `"via": "link"`, `"reason": "already_verified"`} {
		if !strings.Contains(events, want) {
			t.Errorf("no event with %s", want)
		}
	}
	for _, secret := range []string{token, "ada@acme.com"} {
		if strings.Contains(events, secret) || strings.Contains(f.log.String(), secret) {
			t.Errorf("%q is in an event or the log", secret)
		}
	}
}

func TestLinksThatDoNotWork(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada := f.user(t, "ada")
	refused := func(name, link string) {
		t.Helper()
		if status := newBrowser(t).confirm(t, link); status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, status)
		}
		if f.verified(t, ada) {
			t.Errorf("%s: verified", name)
		}
	}

	older, newer := f.send(t, ada), f.send(t, ada)
	refused("replaced", older)
	refused("garbage", f.url+"/t/acme/verify-email?token=nonsense")
	refused("other tenant", strings.Replace(newer, "/t/acme/", "/t/globex/", 1))
	if _, err := f.pool.Exec(ctx, "UPDATE one_time_tokens SET expires_at = now()"); err != nil {
		t.Fatal(err)
	}
	refused("expired", newer)

	// A new address ends the open link and clears the flag.
	bob := f.user(t, "bob")
	link := f.send(t, bob)
	f.want(t, 200, "", "PUT", "/users/"+bob, map[string]any{"email": "robert@acme.com"})
	if status := newBrowser(t).confirm(t, link); status != http.StatusBadRequest || f.verified(t, bob) {
		t.Errorf("after a change of the address: %d", status)
	}

	// Also if the address changes without the token being ended, as it does on a
	// replica of another release, the link does not verify the new one.
	link = f.send(t, bob)
	if _, err := f.pool.Exec(ctx, "UPDATE users SET email = 'bobby@acme.com' WHERE id = $1", bob); err != nil {
		t.Fatal(err)
	}
	if status := newBrowser(t).confirm(t, link); status != http.StatusBadRequest || f.verified(t, bob) {
		t.Errorf("a link to the old address: %d", status)
	}

	// A suspended user cannot use a link.
	eve := f.user(t, "eve")
	link = f.send(t, eve)
	f.want(t, 204, "", "PUT", "/users/"+eve+"/state", map[string]any{"state": "suspended"})
	if status := newBrowser(t).confirm(t, link); status != http.StatusBadRequest || f.verified(t, eve) {
		t.Errorf("a suspended user: %d", status)
	}
	f.want(t, 409, "conflict", "POST", "/users/"+eve+"/email-verification", nil)
}

func TestManagementAPI(t *testing.T) {
	f := newFixture(t)
	ada := f.user(t, "ada")
	f.want(t, 409, "smtp_not_configured", "POST", "/users/"+ada+"/email-verification", nil)

	f.want(t, 204, "", "PUT", "/users/"+ada+"/email-verified", nil)
	if !f.verified(t, ada) {
		t.Fatal("not marked")
	}
	f.want(t, 200, "", "PUT", "/users/"+ada, map[string]any{"email": "ada@acme.com", "name": "Ada"})
	if !f.verified(t, ada) {
		t.Error("the same address lost the flag")
	}
	f.want(t, 200, "", "PUT", "/users/"+ada, map[string]any{"email": "ada@acme.org"})
	if f.verified(t, ada) {
		t.Error("a new address is verified")
	}

	noEmail := f.want(t, 201, "", "POST", "/users", map[string]any{"username": "carol"})["id"].(string)
	f.want(t, 409, "conflict", "PUT", "/users/"+noEmail+"/email-verified", nil)
	f.want(t, 409, "conflict", "POST", "/users/"+noEmail+"/email-verification", nil)
	f.want(t, 404, "not_found", "PUT", "/users/00000000-0000-0000-0000-000000000001/email-verified", nil)

	// Three messages for one user in an hour.
	f.configureSMTP()
	for range 3 {
		f.send(t, ada)
	}
	f.want(t, 429, "rate_limited", "POST", "/users/"+ada+"/email-verification", nil)
}

func (f *fixture) uuid(t *testing.T, id string) pgtype.UUID {
	t.Helper()
	var u pgtype.UUID
	if err := u.Scan(id); err != nil {
		t.Fatal(err)
	}
	return u
}

func (f *fixture) canSignIn(t *testing.T, email, secret string) bool {
	t.Helper()
	_, err := directory.AuthenticateUser(ctx, f.pool, "acme", email, secret, nil)
	return err == nil
}

// A person who signs up with a password and verifies the address with the
// password keeps everything; the one who is shown the password page of someone
// else's account loses it.
func TestPreRegisteredAccount(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()

	// Honest sign-up: the person knows the password they chose.
	ada := f.user(t, "ada")
	if _, err := f.pool.Exec(ctx, "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', 'sub-ada')", f.uuid(t, ada)); err != nil {
		t.Fatal(err)
	}
	link := f.send(t, ada)
	// A page that is asked for the password, a wrong one and none verify nothing,
	// and do not use the link up.
	for _, fields := range []url.Values{{"password": {"not the password at all"}}, {}} {
		res := newBrowser(t).confirmWith(t, link, fields)
		if res.StatusCode != http.StatusUnprocessableEntity || f.verified(t, ada) || !f.canSignIn(t, "ada@acme.com", userPassword) {
			t.Fatalf("without the password: %d", res.StatusCode)
		}
	}
	res := newBrowser(t).confirmWith(t, link, url.Values{"password": {userPassword}})
	if res.StatusCode != http.StatusOK || !f.verified(t, ada) || !f.canSignIn(t, "ada@acme.com", userPassword) {
		t.Fatalf("with the password: %d", res.StatusCode)
	}
	var identities int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM user_identities WHERE user_id = $1", f.uuid(t, ada)).Scan(&identities); err != nil || identities != 1 {
		t.Errorf("identities of the honest user: %d %v", identities, err)
	}

	// Pre-hijack: the attacker made the account with a password and an identity;
	// the victim opens the link and does not know the password.
	victim := f.user(t, "victim")
	if _, err := f.pool.Exec(ctx, "INSERT INTO user_identities (tenant_id, user_id, provider, subject) VALUES ('acme', $1, 'google', 'sub-attacker')", f.uuid(t, victim)); err != nil {
		t.Fatal(err)
	}
	link = f.send(t, victim)
	res = newBrowser(t).confirmWith(t, link, url.Values{"action": {"discard"}})
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("X-Test-Body"), "password reset") {
		t.Fatalf("the victim: %d", res.StatusCode)
	}
	if !f.verified(t, victim) || f.canSignIn(t, "victim@acme.com", userPassword) {
		t.Fatal("the attacker keeps the password, or the address is not verified")
	}
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM user_identities WHERE user_id = $1", f.uuid(t, victim)).Scan(&identities); err != nil || identities != 0 {
		t.Errorf("identities of the victim: %d %v", identities, err)
	}

	var events string
	if err := f.pool.QueryRow(ctx, "SELECT string_agg(row_to_json(a)::text, E'\n') FROM audit_events a WHERE action = 'user.email_verify'").Scan(&events); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"account_cleaned": false`, `"account_cleaned": true`} {
		if !strings.Contains(events, want) {
			t.Errorf("no event with %s in %s", want, events)
		}
	}
	if strings.Contains(events, userPassword) || strings.Contains(events, "argon2") {
		t.Error("a secret is in an event")
	}
}

// Ten wrong passwords lock the page for the user.
func TestPasswordGuessesAreLimited(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada := f.user(t, "ada")
	link := f.send(t, ada)
	b := newBrowser(t)
	clean, _, csrf := b.open(t, link)
	var last int
	for i := 0; i < 11; i++ {
		res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {"guess number " + strings.Repeat("x", i+1)}}, "same-origin")
		last = res.StatusCode
	}
	if last != http.StatusTooManyRequests || f.verified(t, ada) {
		t.Fatalf("the eleventh guess: %d", last)
	}
	// Not even the right password works while it is locked.
	res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {userPassword}}, "same-origin")
	if res.StatusCode != http.StatusTooManyRequests || f.verified(t, ada) {
		t.Fatalf("the right password in the lockout: %d", res.StatusCode)
	}
}

// A user without a password (invited) and one whose address an administrator
// verified keep their state.
func TestNoPasswordNoQuestion(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	out := f.want(t, 201, "", "POST", "/users", map[string]any{"email": "ivy@acme.com"})
	ivy := out["id"].(string)
	link := f.send(t, ivy)
	if _, status, _ := newBrowser(t).open(t, link); status != http.StatusOK {
		t.Fatal(status)
	}
	res := newBrowser(t).confirmWith(t, link, url.Values{})
	if res.StatusCode != http.StatusOK || !f.verified(t, ivy) {
		t.Fatalf("an invited user: %d", res.StatusCode)
	}
}

// A database that fails shows the generic error page, and a link of a user who
// has no row is not valid.
func TestDatabaseFailureAndMissingUser(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada, bob := f.user(t, "ada"), f.user(t, "bob")
	gone := f.send(t, bob)
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"SET LOCAL session_replication_role = replica", "DELETE FROM users WHERE id = '" + bob + "'"} {
		if _, err := tx.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if status := newBrowser(t).confirm(t, gone); status != http.StatusBadRequest {
		t.Errorf("a user without a row: %d", status)
	}
	link := f.send(t, ada)
	b := newBrowser(t)
	clean, _, csrf := b.open(t, link)
	if _, err := f.pool.Exec(ctx, "ALTER TABLE users RENAME TO users_away"); err != nil {
		t.Fatal(err)
	}
	if res, _ := b.do(t, http.MethodGet, clean, nil, ""); res.StatusCode != http.StatusInternalServerError {
		t.Errorf("page: %d", res.StatusCode)
	}
	if res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {userPassword}}, "same-origin"); res.StatusCode != http.StatusInternalServerError {
		t.Errorf("form: %d", res.StatusCode)
	}
}
