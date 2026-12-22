package invitation_test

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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/invitation"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
)

var ctx = context.Background()

const password = "correct horse battery"

type fixture struct {
	// then is what the invitation page does after the invitation was accepted.
	then          func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) bool
	pool          *pgxpool.Pool
	queue         *mail.Queue
	mails         *mailtest.Server
	url           string
	admin         map[string]string // management token by tenant
	helpdesk      string            // acme token with tugra:users:* only
	secrets       map[string]string // backend secret by tenant
	log           *bytes.Buffer
	configureSMTP func()
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{admin: map[string]string{}, secrets: map[string]string{}, log: &bytes.Buffer{}}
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
	service, err := invitation.New(invitation.Options{
		Pool: pool, SMTP: smtp, Queue: f.queue, Limiter: limiter, Audit: recorder,
		PublicURL: f.url, CSRFKeys: box.DeriveAll("invitation-csrf"), Logger: logger,
		Then: func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) bool {
			return f.then != nil && f.then(w, r, tenant, issuerURL, user)
		},
	})
	must(err)
	direct := signin.NewEndpoint(pool, session.NewService(pool, box, token.NewIssuer(signing)), limiter, totp.NewStore(pool, box, limiter, logger), recorder, logger)
	srv.Config.Handler = server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: f.url, PublicKeys: signing.Public,
		API: api.New(pool, management.NewAuthenticator(pool, signing, logger), signing,
			api.Mail{Store: smtp, Limiter: limiter, Invitations: service}, nil, f.url, recorder, logger).Handler(),
		SignIn:           direct.Serve,
		AcceptInvitation: direct.AcceptInvitation(service.Accept),
		InvitationPage:   service.Show, InvitationSubmit: service.Submit,
	}, logger)
	srv.Start()
	t.Cleanup(srv.Close)
	access := func(tenant, client string) string {
		signed, err := token.NewIssuer(signing).Access(ctx, tenant, f.url+"/t/"+tenant, token.Access{Subject: client, Audience: "tugra", ClientID: client})
		must(err)
		return signed
	}
	for _, tenant := range []string{"acme", "globex"} {
		must(directory.CreateTenant(ctx, pool, tenant, tenant))
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: "admins", Permissions: directory.ManagementPermissions}))
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: "desk", Permissions: []string{"tugra:users:read", "tugra:users:write"}}))
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: "staff"}))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, pool, tenant, "admin", "admins"))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "backend", Grants: []string{directory.GrantDirectSignIn}}))
		f.secrets[tenant] = directory.NewSecret()
		_, err := directory.AddClientSecret(ctx, pool, tenant, "backend", f.secrets[tenant])
		must(err)
		f.admin[tenant] = access(tenant, "admin")
	}
	must(directory.CreateClient(ctx, pool, "acme", directory.Client{ID: "helpdesk", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
	must(directory.AssignClientRole(ctx, pool, "acme", "helpdesk", "desk"))
	f.helpdesk = access("acme", "helpdesk")
	return f
}

// call calls the management API on a path below the tenant acme.
func (f *fixture) call(t *testing.T, bearer, method, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.url+"/api/v1/tenants/acme"+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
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
	got, out := f.call(t, f.admin["acme"], method, path, body)
	if got != status || (code != "" && out["error"] != code) {
		t.Fatalf("%s %s: %d %v, want %d %s", method, path, got, out, status, code)
	}
	return out
}

type listed struct {
	id, email string
	roles     []any
	expires   time.Time
}

func (f *fixture) list(t *testing.T) []listed {
	t.Helper()
	out := f.want(t, 200, "", "GET", "/invitations", nil)
	var all []listed
	for _, item := range out["items"].([]any) {
		m := item.(map[string]any)
		expires, err := time.Parse(time.RFC3339, m["expires_at"].(string))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, listed{id: m["user_id"].(string), email: m["email"].(string), roles: m["roles"].([]any), expires: expires})
	}
	return all
}

var linkPattern = regexp.MustCompile(`http://[^\s"<>]+/accept-invitation\?token=[A-Za-z0-9_-]+`)

func (f *fixture) delivered(t *testing.T) []mailtest.Message {
	t.Helper()
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	return f.mails.Messages()
}

// mailed does the request, expects 204 and one message, and returns its link.
func (f *fixture) mailed(t *testing.T, method, path string, body any) string {
	t.Helper()
	before := len(f.delivered(t))
	f.want(t, 204, "", method, path, body)
	messages := f.delivered(t)
	if len(messages) != before+1 {
		t.Fatalf("%d messages, want %d", len(messages), before+1)
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(messages[before].Data)))
	if err != nil {
		t.Fatal(err)
	}
	link := linkPattern.FindString(string(decoded))
	if !strings.HasPrefix(link, f.url+"/t/acme/accept-invitation?") {
		t.Fatalf("no link in %s", decoded)
	}
	return link
}

func (f *fixture) invite(t *testing.T, email string, roles ...string) (link, id string) {
	t.Helper()
	link = f.mailed(t, "POST", "/invitations", map[string]any{"email": email, "roles": roles})
	for _, i := range f.list(t) {
		if i.email == strings.ToLower(email) {
			return link, i.id
		}
	}
	t.Fatalf("%s is not listed", email)
	return "", ""
}

func secretOf(link string) string { return link[strings.Index(link, "=")+1:] }

// accept calls the direct API.
func (f *fixture) accept(t *testing.T, tenant, secret, pass string) (int, string) {
	t.Helper()
	return f.direct(t, tenant, "/invitations/accept", map[string]string{"token": secret, "password": pass})
}

func (f *fixture) direct(t *testing.T, tenant, path string, body map[string]string) (int, string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+path, bytes.NewReader(raw))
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

func (f *fixture) signIn(t *testing.T, login string) int {
	t.Helper()
	status, _ := f.direct(t, "acme", "/sign-in", map[string]string{"login": login, "password": password})
	return status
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

func (b browser) acceptPage(t *testing.T, link, pass string) int {
	t.Helper()
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK {
		return status
	}
	res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {pass}}, "same-origin")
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

func (f *fixture) audited(t *testing.T, action, outcome string) int {
	t.Helper()
	return f.count(t, "SELECT count(*) FROM audit_events WHERE tenant_id = 'acme' AND action = $1 AND outcome = $2", action, outcome)
}

func TestInviteAndAcceptOnce(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	link, id := f.invite(t, "Ada@Acme.com", "staff")

	list := f.list(t)
	if len(list) != 1 || !slices.Equal(list[0].roles, []any{"staff"}) {
		t.Fatalf("list: %+v", list)
	}
	if left := time.Until(list[0].expires); left < 7*24*time.Hour-time.Minute || left > 7*24*time.Hour+time.Minute {
		t.Fatalf("lifetime %s, want the default of 7 days", left)
	}
	if u := f.want(t, 200, "", "GET", "/users/"+id, nil); u["state"] != "invited" || u["email_verified"] != false {
		t.Fatalf("invited: %v", u)
	}

	// Opening the link, also twice, changes nothing.
	newBrowser(t).open(t, link)
	b := newBrowser(t)
	clean, status, csrf := b.open(t, link)
	if status != http.StatusOK || csrf == "" {
		t.Fatalf("page: %d", status)
	}
	for name, attempt := range map[string]struct {
		form url.Values
		site string
	}{
		"other site": {url.Values{"csrf": {csrf}, "password": {password}}, "cross-site"},
		"no csrf":    {url.Values{"password": {password}}, "same-origin"},
	} {
		if res, _ := b.do(t, http.MethodPost, clean, attempt.form, attempt.site); res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: %d", name, res.StatusCode)
		}
	}
	if res, _ := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {"short"}}, "same-origin"); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("short password: %d", res.StatusCode)
	}
	if res, body := b.do(t, http.MethodPost, clean, url.Values{"csrf": {csrf}, "password": {password}}, "same-origin"); res.StatusCode != http.StatusOK {
		t.Fatalf("accept: %d %s", res.StatusCode, body)
	}
	if u := f.want(t, 200, "", "GET", "/users/"+id, nil); u["state"] != "active" || u["email_verified"] != true {
		t.Fatalf("accepted: %v", u)
	}
	if status := f.signIn(t, "ada@acme.com"); status != http.StatusOK {
		t.Fatalf("sign-in: %d", status)
	}
	if status := newBrowser(t).acceptPage(t, link, "another long password"); status != http.StatusBadRequest {
		t.Fatalf("second use of the link: %d", status)
	}
	if status, body := f.accept(t, "acme", secretOf(link), "another long password"); status != http.StatusBadRequest || !strings.Contains(body, "invalid_token") {
		t.Fatalf("second use: %d %s", status, body)
	}
	if len(f.list(t)) != 0 {
		t.Fatal("an accepted invitation is listed")
	}
	if f.audited(t, "invitation.create", "success") != 1 || f.audited(t, "invitation.accept", "success") != 1 {
		t.Fatal("not audited")
	}
	if strings.Contains(f.log.String(), secretOf(link)) || strings.Contains(f.log.String(), password) {
		t.Fatalf("secret in the log: %s", f.log)
	}
}

func TestAcceptThroughTheDirectAPI(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	link, id := f.invite(t, "ada@acme.com")
	secret := secretOf(link)

	if status, body := f.accept(t, "globex", secret, password); status != http.StatusBadRequest || !strings.Contains(body, "invalid_token") {
		t.Fatalf("other tenant: %d %s", status, body)
	}
	if status := newBrowser(t).acceptPage(t, strings.Replace(link, "/t/acme/", "/t/globex/", 1), password); status != http.StatusBadRequest {
		t.Fatalf("page of the other tenant: %d", status)
	}
	if status, body := f.accept(t, "acme", secret, "short"); status != http.StatusBadRequest || !strings.Contains(body, "invalid_request") {
		t.Fatalf("short password: %d %s", status, body)
	}
	if status, body := f.accept(t, "acme", secret, password); status != http.StatusNoContent {
		t.Fatalf("accept: %d %s", status, body)
	}
	if u := f.want(t, 200, "", "GET", "/users/"+id, nil); u["state"] != "active" || u["email_verified"] != true {
		t.Fatalf("accepted: %v", u)
	}
	f.exec(t, "UPDATE clients SET grants = '{client_credentials}' WHERE tenant_id = 'acme' AND id = 'backend'")
	if status, _ := f.accept(t, "acme", secret, password); status == http.StatusNoContent || status == http.StatusBadRequest {
		t.Fatalf("a client without direct_sign_in: %d", status)
	}
}

func TestLinksThatStopWorking(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	refused := func(link, why string) {
		t.Helper()
		if status := newBrowser(t).acceptPage(t, link, password); status != http.StatusBadRequest {
			t.Fatalf("%s: %d", why, status)
		}
		if status, body := f.accept(t, "acme", secretOf(link), password); status != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", why, status, body)
		}
	}

	expired, id := f.invite(t, "ada@acme.com")
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now() - interval '1 second'")
	refused(expired, "expired")
	if len(f.list(t)) != 0 {
		t.Fatal("an expired invitation is listed")
	}

	resent := f.mailed(t, "POST", "/invitations/"+id+"/resend", nil)
	again := f.mailed(t, "POST", "/invitations/"+id+"/resend", nil)
	refused(resent, "replaced by a resend")

	f.want(t, 204, "", "DELETE", "/invitations/"+id, nil)
	refused(again, "revoked")
	f.want(t, 404, "not_found", "DELETE", "/invitations/"+id, nil)
	if len(f.list(t)) != 0 {
		t.Fatal("a revoked invitation is listed")
	}
	if f.audited(t, "invitation.resend", "success") != 2 || f.audited(t, "invitation.revoke", "success") != 1 {
		t.Fatal("not audited")
	}

	suspended, id := f.invite(t, "bob@acme.com")
	f.want(t, 204, "", "PUT", "/users/"+id+"/state", map[string]any{"state": "suspended"})
	refused(suspended, "suspended")
	f.want(t, 409, "conflict", "POST", "/invitations/"+id+"/resend", nil)

	moved, id := f.invite(t, "carl@acme.com")
	// Also without the token being ended, as a replica of another release might.
	f.exec(t, "UPDATE users SET email = 'carl@elsewhere.com' WHERE email = 'carl@acme.com'")
	refused(moved, "changed address")
	if u := f.want(t, 200, "", "GET", "/users/"+id, nil); u["state"] != "invited" {
		t.Fatalf("changed address: %v", u)
	}

	activated, id := f.invite(t, "dan@acme.com")
	f.want(t, 204, "", "PUT", "/users/"+id+"/state", map[string]any{"state": "active"})
	refused(activated, "activated without accepting")
}

func TestInviteAnExistingAddress(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	ada := f.want(t, 201, "", "POST", "/users", map[string]any{"email": "ada@acme.com", "password": password})["id"].(string)
	before := len(f.delivered(t))

	// The same answer as for a new address, and nothing happens.
	status, out := f.call(t, f.admin["acme"], "POST", "/invitations", map[string]any{"email": "Ada@acme.com", "roles": []string{"admins"}})
	if status != http.StatusNoContent || len(out) != 0 {
		t.Fatalf("existing address: %d %v", status, out)
	}
	if got := len(f.delivered(t)); got != before {
		t.Fatalf("%d messages", got-before)
	}
	u := f.want(t, 200, "", "GET", "/users/"+ada, nil)
	if roles, _ := u["roles"].([]any); len(roles) != 0 || u["state"] != "active" || len(f.list(t)) != 0 {
		t.Fatalf("changed: %v", u)
	}

	// A user that was created without a password is invited: the invitation
	// adds the message and the roles.
	bob := f.want(t, 201, "", "POST", "/users", map[string]any{"email": "bob@acme.com"})["id"].(string)
	_, id := f.invite(t, "bob@acme.com", "staff")
	if id != bob || !slices.Equal(f.list(t)[0].roles, []any{"staff"}) {
		t.Fatalf("invited user: %s, %+v", id, f.list(t))
	}
}

func TestEscalation(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	helpdesk := func(status int, code, method, path string, body any) {
		t.Helper()
		got, out := f.call(t, f.helpdesk, method, path, body)
		if got != status || (code != "" && out["error"] != code) {
			t.Fatalf("%s %s: %d %v, want %d %s", method, path, got, out, status, code)
		}
	}
	helpdesk(403, "escalation", "POST", "/invitations", map[string]any{"email": "eve@acme.com", "roles": []string{"staff", "admins"}})
	if f.count(t, "SELECT count(*) FROM users WHERE email = 'eve@acme.com'") != 0 || len(f.delivered(t)) != 0 {
		t.Fatal("an escalating invitation left something behind")
	}
	helpdesk(204, "", "POST", "/invitations", map[string]any{"email": "bob@acme.com", "roles": []string{"desk", "staff"}})

	// An invitation of somebody who holds more is out of reach.
	link, id := f.invite(t, "root@acme.com", "admins")
	helpdesk(403, "escalation", "POST", "/invitations/"+id+"/resend", nil)
	helpdesk(403, "escalation", "DELETE", "/invitations/"+id, nil)
	before := len(f.delivered(t))
	// Inviting the address again answers as always and does nothing.
	helpdesk(204, "", "POST", "/invitations", map[string]any{"email": "root@acme.com", "roles": []string{"staff"}})
	if len(f.delivered(t)) != before || f.count(t, "SELECT count(*) FROM user_roles WHERE user_id = $1", id) != 1 {
		t.Fatal("a helpdesk changed the invitation of an administrator")
	}
	if status, body := f.accept(t, "acme", secretOf(link), password); status != http.StatusNoContent {
		t.Fatalf("the link: %d %s", status, body)
	}
	if f.audited(t, "invitation.create", "denied") != 1 {
		t.Fatal("not audited as denied")
	}
}

func TestInviteRefusals(t *testing.T) {
	f := newFixture(t)
	body := map[string]any{"email": "ada@acme.com"}
	f.want(t, 409, "smtp_not_configured", "POST", "/invitations", body)
	f.configureSMTP()
	for name, bad := range map[string]map[string]any{
		"no address":   {},
		"not address":  {"email": "ada"},
		"unknown role": {"email": "ada@acme.com", "roles": []string{"nobody"}},
		"too short":    {"email": "ada@acme.com", "expires_in_seconds": 10},
		"too long":     {"email": "ada@acme.com", "expires_in_seconds": 31 * 24 * 3600},
		"negative":     {"email": "ada@acme.com", "expires_in_seconds": -1},
	} {
		if status, out := f.call(t, f.admin["acme"], "POST", "/invitations", bad); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	for range 3 {
		f.want(t, 204, "", "POST", "/invitations", body)
	}
	f.want(t, 429, "rate_limited", "POST", "/invitations", body)
	f.want(t, 404, "not_found", "POST", "/invitations/00000000-0000-0000-0000-000000000000/resend", nil)
	// A token of another tenant has no access.
	if status, _ := f.call(t, f.admin["globex"], "GET", "/invitations", nil); status != http.StatusForbidden && status != http.StatusUnauthorized {
		t.Fatalf("other tenant: %d", status)
	}
}

func TestLifetime(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	settings := f.want(t, 200, "", "GET", "/settings", nil)
	if settings["invitation_ttl_seconds"] != float64(7*24*3600) {
		t.Fatalf("default: %v", settings)
	}
	settings["invitation_ttl_seconds"] = 3600
	f.want(t, 200, "", "PUT", "/settings", settings)
	near := func(email string, want time.Duration) {
		t.Helper()
		for _, i := range f.list(t) {
			if i.email == email {
				if left := time.Until(i.expires); left < want-time.Minute || left > want+time.Minute {
					t.Fatalf("%s expires in %s, want %s", email, left, want)
				}
				return
			}
		}
		t.Fatalf("%s is not listed", email)
	}
	f.invite(t, "ada@acme.com")
	near("ada@acme.com", time.Hour)
	f.mailed(t, "POST", "/invitations", map[string]any{"email": "bob@acme.com", "expires_in_seconds": 600})
	near("bob@acme.com", 10*time.Minute)
	// Pages of the list.
	first := f.want(t, 200, "", "GET", "/invitations?limit=1", nil)
	rest := f.want(t, 200, "", "GET", "/invitations?limit=1&after="+first["next"].(string), nil)
	if len(first["items"].([]any)) != 1 || len(rest["items"].([]any)) != 1 || rest["next"] != nil {
		t.Fatalf("pages: %v %v", first, rest)
	}
}

// An accepted invitation is not undone by a lockout that cannot be cleared; the
// failure is logged with the tenant.
func TestAcceptLogsALockoutThatCannotBeCleared(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	link, _ := f.invite(t, "ada@acme.com")
	f.signIn(t, "ada@acme.com")
	f.exec(t, `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_delete BEFORE DELETE ON rate_limits FOR EACH ROW EXECUTE FUNCTION refuse_delete()`)
	if status, body := f.accept(t, "acme", secretOf(link), password); status != http.StatusNoContent {
		t.Fatalf("accept: %d %s", status, body)
	}
	if logs := f.log.String(); !strings.Contains(logs, "cannot clear the sign-in lockout") || !strings.Contains(logs, "tenant=acme") {
		t.Errorf("logs: %s", logs)
	}
}

// A page that goes on after the invitation was accepted gets the user whose
// password was just set, and answers in place of the page that says it is done.
// The link works once all the same.
func TestAcceptedInvitationGoesOnWithTheUser(t *testing.T) {
	f := newFixture(t)
	f.configureSMTP()
	link, id := f.invite(t, "ada@acme.com", "staff")
	var gotTenant, gotIssuer, gotUser string
	f.then = func(w http.ResponseWriter, _ *http.Request, tenant, issuerURL string, user pgtype.UUID) bool {
		gotTenant, gotIssuer, gotUser = tenant, issuerURL, directory.UUIDString(user)
		w.WriteHeader(http.StatusTeapot)
		return true
	}
	if status := newBrowser(t).acceptPage(t, link, password); status != http.StatusTeapot {
		t.Fatalf("accept: %d", status)
	}
	if gotTenant != "acme" || gotUser != id || !strings.HasPrefix(gotIssuer, f.url) {
		t.Errorf("tenant %q, issuer %q, user %q, want user %q", gotTenant, gotIssuer, gotUser, id)
	}
	if status := newBrowser(t).acceptPage(t, link, "another long password"); status != http.StatusBadRequest {
		t.Fatalf("second use of the link: %d", status)
	}
}
