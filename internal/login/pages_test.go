package login_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/totp/totptest"
)

const (
	publicURL = "https://id.example.com"
	origin    = publicURL
	password  = "correct horse battery"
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

// fixture serves the pages of tenants acme and globex. The authorization
// endpoint does not exist yet, so the tests stand in for it: they store a
// request, and their continuation records what the page hands over.
type fixture struct {
	url   string
	pool  *pgxpool.Pool
	store *login.Store
	sso   *sso.Service
	auth  *signin.Authenticator
	// factors and second are the second factor of the sign-in.
	factors *totp.Store
	second  *login.SecondFactor
	account *login.Account
	// passkeys is the store of the account page.
	passkeys *passkey.Store
	kit      *enrolcodetest.Kit
	ada      directory.User
	logs     *syncBuffer

	mu        sync.Mutex
	continued []login.Completed
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	pool := newPool(t)
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := &fixture{pool: pool, store: login.NewStore(pool), logs: logs}
	user := func(tenant string, p directory.Profile, state string) directory.User {
		t.Helper()
		u, err := directory.CreateUser(ctx, pool, tenant, directory.NewUser{Profile: p, Password: password})
		if err != nil {
			t.Fatal(err)
		}
		if state != "" {
			if _, err := pool.Exec(ctx, `UPDATE users SET state = $1 WHERE id = $2`, state, u.ID); err != nil {
				t.Fatal(err)
			}
		}
		return u
	}
	f.ada = user("acme", directory.Profile{Email: "ada@acme.com", Username: "ada", Name: "Ada"}, "")
	user("acme", directory.Profile{Email: "sam@acme.com"}, "suspended")
	user("globex", directory.Profile{Email: "ada@acme.com"}, "")

	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.sso, err = sso.NewService(pool, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	f.auth = signin.NewAuthenticator(pool, limiter, logger)
	recorder := audit.NewRecorder(pool, logger)
	recorder.Limiter = limiter
	f.factors = totp.NewStore(pool, box, limiter, logger).WithClock(totptest.Now).WithRecoveryAudit(recorder)
	resolver := clientip.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	f.kit = enrolcodetest.New(t, pool, box, limiter, logger)
	f.passkeys, err = passkey.NewStore(pool, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	f.second = login.NewSecondFactor(login.SecondOptions{
		Pool: pool, Factors: f.factors, Steps: onetime.New(pool), Enrol: f.kit.Service, SSO: f.sso, Audit: recorder,
		Passkeys: f.passkeys, Limiter: limiter, ClientIP: resolver,
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
	})
	f.account = login.NewAccount(login.AccountOptions{
		Passkeys: f.passkeys,
		Pool:     pool, Factors: f.factors, Authenticator: f.auth, SSO: f.sso, Audit: recorder, ClientIP: resolver, Enrol: f.kit.Service,
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("account-csrf"), Logger: logger,
	})
	pages := login.NewPages(login.Options{
		Pool: pool, Second: f.second, Store: f.store, Authenticator: f.auth, SSO: f.sso, Audit: recorder,
		Passkeys: f.passkeys, Limiter: limiter,
		ClientIP:  clientip.New([]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}),
		PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
		ResetAvailable: func(_ context.Context, tenant string) bool { return tenant == "globex" },
		Continue: func(w http.ResponseWriter, _ *http.Request, c login.Completed) {
			f.mu.Lock()
			f.continued = append(f.continued, c)
			f.mu.Unlock()
			w.Header().Set("Location", "https://app.example.com/callback")
			w.WriteHeader(http.StatusSeeOther)
		},
	})
	srv := httptest.NewServer(server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: publicURL, LoginPage: pages.Show, LoginSubmit: pages.Submit,
		LoginMFAPage: f.second.Show, LoginMFASubmit: f.second.Submit, AccountMFAPage: f.account.Show, AccountMFASubmit: f.account.Submit,
		AccountPage: f.account.ShowHome, AccountSubmit: f.account.SubmitHome,
		Branding: func(ctx context.Context, tenant string) (page.Brand, error) {
			b, err := directory.GetBranding(ctx, pool, tenant)
			return page.Brand{Title: b.PageTitle, Logo: b.Logo, DefaultLocale: b.DefaultLocale}, err
		},
	}, logger))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fixture) completed() []login.Completed {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.continued)
}

// request stores an authorization request, as the authorization endpoint does.
func (f *fixture) request(t *testing.T, tenant, hint string) string {
	t.Helper()
	id, err := f.store.Create(context.Background(), tenant, login.Request{ClientID: "app", LoginHint: hint, Data: []byte(`{"state":"xyz"}`)})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type response struct {
	*http.Response
	body string
}

// send does not follow redirects.
func send(t *testing.T, req *http.Request) response {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return response{res, string(b)}
}

func (f *fixture) get(t *testing.T, tenant, id string, mods ...func(*http.Request)) response {
	t.Helper()
	u := f.url + "/t/" + tenant + "/login"
	if id != "" {
		u += "?request=" + url.QueryEscape(id)
	}
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

// post sends the form like a browser on the page.
func (f *fixture) post(t *testing.T, tenant string, form url.Values, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/"+tenant+"/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

var hidden = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

// fields returns the hidden fields of the form on a page.
func fields(t *testing.T, body string) url.Values {
	t.Helper()
	v := url.Values{}
	for _, m := range hidden.FindAllStringSubmatch(body, -1) {
		v.Set(m[1], m[2])
	}
	if v.Get("request") == "" || v.Get("csrf") == "" {
		t.Fatalf("the page has no request or csrf field:\n%s", body)
	}
	return v
}

// form fetches the page of a request and returns what a browser would send.
func (f *fixture) form(t *testing.T, tenant, id, user, secret string) url.Values {
	t.Helper()
	res := f.get(t, tenant, id)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the page answered %d", res.StatusCode)
	}
	v := fields(t, res.body)
	v.Del("passkey_start") // the button of another form of the page
	v.Set("login", user)
	v.Set("password", secret)
	return v
}

func ssoCookie(res response) *http.Cookie {
	for _, c := range res.Cookies() {
		if strings.HasSuffix(c.Name, "tugra_sso") {
			return c
		}
	}
	return nil
}

func withCookie(c *http.Cookie) func(*http.Request) {
	return func(r *http.Request) { r.AddCookie(c) }
}

func (f *fixture) events(t *testing.T, tenant string) []audit.Stored {
	t.Helper()
	events, err := audit.List(context.Background(), f.pool, tenant, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(events)
	return events
}

func TestPageShowsTheForm(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", `a"><script>alert(1)</script>`)
	res := f.get(t, "acme", id)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	for name, want := range map[string]string{
		"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
	} {
		if got := res.Header.Get(name); got != want {
			t.Errorf("%s = %q", name, got)
		}
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("policy %q", csp)
	}
	for _, want := range []string{
		`<form method="post" action="login">`,
		`name="login"`, `autocomplete="username"`,
		`name="password"`, `autocomplete="current-password"`, `type="password"`,
		`<label for="login">`, `<label for="password">`,
		`name="viewport"`, `<html lang="en">`,
	} {
		if !strings.Contains(res.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	// The hint is escaped and cannot break out of the field.
	if strings.Contains(res.body, "<script>") || !strings.Contains(res.body, "&lt;script&gt;") {
		t.Errorf("the hint is not escaped:\n%s", res.body)
	}
	if got := fields(t, res.body).Get("request"); got != id {
		t.Errorf("request field %q", got)
	}
	// A page for the same request is the same, so a reload keeps working.
	if again := f.get(t, "acme", id); fields(t, again.body).Get("csrf") != fields(t, res.body).Get("csrf") {
		t.Error("the csrf token changes with a reload")
	}
	// It does not tell who the application is or what it asked for.
	if strings.Contains(res.body, "xyz") {
		t.Error("the stored request is shown")
	}
}

func TestPageLinksToThePasswordResetWhereItWorks(t *testing.T) {
	f := newFixture(t)
	for tenant, want := range map[string]bool{"acme": false, "globex": true} {
		body := f.get(t, tenant, f.request(t, tenant, "")).body
		if got := strings.Contains(body, `href="forgot-password"`); got != want {
			t.Errorf("%s: link %v, want %v", tenant, got, want)
		}
	}
}

func TestPageRefusesRequestsItCannotTrust(t *testing.T) {
	f := newFixture(t)
	other := f.request(t, "globex", "")
	expired := f.request(t, "acme", "")
	if _, err := f.pool.Exec(context.Background(), `UPDATE login_requests SET expires_at = now() - interval '1 second' WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{
		"no request":        "",
		"garbage":           "not-a-request-id",
		"expired":           expired,
		"another tenant's":  other,
		"unknown but valid": strings.Repeat("A", 43),
	} {
		res := f.get(t, "acme", id)
		if res.StatusCode != http.StatusBadRequest || res.Header.Get("Location") != "" {
			t.Errorf("%s: status %d, location %q", name, res.StatusCode, res.Header.Get("Location"))
		}
		if strings.Contains(res.body, "<form") || strings.Contains(res.body, id) && id != "" {
			t.Errorf("%s: the page shows a form or repeats the id", name)
		}
		if res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: the error page lacks headers", name)
		}
	}
	// A tenant that does not exist has no page, and the system realm has none.
	if res := f.get(t, "nobody", other); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown tenant: %d", res.StatusCode)
	}
	for _, path := range []string{"/system/login?request=" + other, "/t/system/login?request=" + other} {
		req, _ := http.NewRequest(http.MethodGet, f.url+path, nil)
		if res := send(t, req); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s answered %d", path, res.StatusCode)
		}
		req, _ = http.NewRequest(http.MethodPost, f.url+strings.Split(path, "?")[0], nil)
		if res := send(t, req); res.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s answered %d", path, res.StatusCode)
		}
	}
}

func TestSignInThroughTheFormEstablishesTheSessionAndContinues(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "")
	res := f.post(t, "acme", f.form(t, "acme", id, "Ada@ACME.com", password))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d: %s", res.StatusCode, res.body)
	}
	cookie := ssoCookie(res)
	if cookie == nil || cookie.Name != "__Secure-tugra_sso" || !cookie.HttpOnly || !cookie.Secure || cookie.Path != "/t/acme" {
		t.Fatalf("cookie %+v", cookie)
	}
	// The cookie opens a session of the user in this tenant only.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(cookie)
	s, err := f.sso.FromRequest(context.Background(), r, "acme")
	if err != nil || s.UserID != f.ada.ID {
		t.Fatalf("session %+v, %v", s, err)
	}
	if _, err := f.sso.FromRequest(context.Background(), r, "globex"); err == nil {
		t.Error("the cookie works in another tenant")
	}
	done := f.completed()
	if len(done) != 1 {
		t.Fatalf("%d continuations", len(done))
	}
	c := done[0]
	if c.Tenant != "acme" || c.IssuerURL != publicURL+"/t/acme" || c.Request.ClientID != "app" || string(c.Request.Data) != `{"state":"xyz"}` ||
		c.User.ID != f.ada.ID || c.Session.ID != s.ID {
		t.Errorf("continuation %+v", c)
	}
	// The request works once: the same form cannot be sent again.
	again := f.post(t, "acme", f.form(t, "acme", f.request(t, "acme", ""), "ada", password))
	if again.StatusCode != http.StatusSeeOther {
		t.Fatalf("another request: %d", again.StatusCode)
	}
	stale := fields(t, f.get(t, "acme", f.request(t, "acme", "")).body)
	stale.Del("passkey_start")
	stale.Set("login", "ada")
	stale.Set("password", password)
	first := f.post(t, "acme", stale)
	second := f.post(t, "acme", stale)
	if first.StatusCode != http.StatusSeeOther || second.StatusCode != http.StatusBadRequest {
		t.Errorf("a request used twice: %d then %d", first.StatusCode, second.StatusCode)
	}
	if len(f.completed()) != 3 {
		t.Errorf("%d continuations, want 3", len(f.completed()))
	}
	// The sign-in is audited, with the user as the actor and no secret.
	events := f.events(t, "acme")
	ada := directory.UUIDString(f.ada.ID)
	if e := events[0]; e.Action != "user.sign_in" || e.Outcome != audit.Success || e.Actor.Type != audit.User || e.Actor.ID != ada ||
		e.Target.ID != ada || e.Details["client"] != "app" || e.Details["via"] != "browser" {
		t.Errorf("event %+v", e)
	}
}

func TestSignInEndsTheSessionTheBrowserHadBefore(t *testing.T) {
	f := newFixture(t)
	first := f.post(t, "acme", f.form(t, "acme", f.request(t, "acme", ""), "ada", password))
	old := ssoCookie(first)
	second := f.post(t, "acme", f.form(t, "acme", f.request(t, "acme", ""), "ada", password), withCookie(old))
	fresh := ssoCookie(second)
	if fresh == nil || fresh.Value == old.Value {
		t.Fatalf("the token did not change: %+v", fresh)
	}
	check := func(c *http.Cookie) error {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(c)
		_, err := f.sso.FromRequest(context.Background(), r, "acme")
		return err
	}
	if err := check(old); err == nil {
		t.Error("the old session still works")
	}
	if err := check(fresh); err != nil {
		t.Errorf("the new session does not work: %v", err)
	}
}

func TestWrongCredentialsLookTheSame(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "")
	base := f.form(t, "acme", id, "", "")
	try := func(user, secret string) response {
		v := url.Values{}
		for k, vals := range base {
			v[k] = vals
		}
		v.Set("login", user)
		v.Set("password", secret)
		return f.post(t, "acme", v)
	}
	wrong := try("ada", "a wrong password")
	for name, res := range map[string]response{
		"unknown email":    try("nobody@acme.com", "a wrong password"),
		"unknown username": try("nobody", "a wrong password"),
		"suspended":        try("sam@acme.com", password),
		"other tenant":     try("ada@acme.com", "globex"),
	} {
		if res.StatusCode != http.StatusUnauthorized || res.StatusCode != wrong.StatusCode {
			t.Errorf("%s: status %d, want %d", name, res.StatusCode, wrong.StatusCode)
		}
		// The page repeats the typed login, so compare without it.
		if normalize(res.body) != normalize(wrong.body) {
			t.Errorf("%s: another answer than for a wrong password:\n%s\n---\n%s", name, res.body, wrong.body)
		}
		if ssoCookie(res) != nil {
			t.Errorf("%s: a cookie was set", name)
		}
	}
	if !strings.Contains(wrong.body, `role="alert"`) || strings.Contains(wrong.body, "a wrong password") {
		t.Errorf("the failure page %s", wrong.body)
	}
	// A failure keeps the request, so the user can try again.
	if res := f.post(t, "acme", try0(base, "ada", password)); res.StatusCode != http.StatusSeeOther {
		t.Errorf("sign-in after failures: %d", res.StatusCode)
	}
	// Failures are audited in the same way for every reason: no login, no actor.
	for _, e := range f.events(t, "acme") {
		if e.Outcome != audit.Failure {
			continue
		}
		if e.Action != "user.sign_in" || e.Actor.Type != audit.Anonymous || e.Actor.ID != "" || e.Target.Type != "client" || e.Target.ID != "app" ||
			e.Details["reason"] != "invalid_credentials" || e.Details["via"] != "browser" || len(e.Details) != 2 {
			t.Errorf("failure %+v", e)
		}
	}
}

func try0(base url.Values, user, secret string) url.Values {
	v := url.Values{}
	for k, vals := range base {
		v[k] = vals
	}
	v.Set("login", user)
	v.Set("password", secret)
	return v
}

var typed = regexp.MustCompile(`name="login"[^>]*value="[^"]*"`)

func normalize(body string) string { return typed.ReplaceAllString(body, `name="login"`) }

func TestMalformedCredentialsAreRefusedWithoutCounting(t *testing.T) {
	f := newFixture(t)
	base := f.form(t, "acme", f.request(t, "acme", ""), "", "")
	for name, c := range map[string][2]string{
		"no login":      {"", password},
		"no password":   {"ada", ""},
		"long password": {"ada", strings.Repeat("a", 1025)},
		"long login":    {strings.Repeat("a", 321), password},
		"bad utf-8":     {"ada", "\xff\xfe"},
	} {
		res := f.post(t, "acme", try0(base, c[0], c[1]))
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(res.body, `role="alert"`) {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	// Nothing was counted against the account.
	for i := 0; i < 4; i++ {
		f.post(t, "acme", try0(base, "ada", "wrong"+strconv.Itoa(i)))
	}
	if res := f.post(t, "acme", try0(base, "ada", password)); res.StatusCode != http.StatusSeeOther {
		t.Errorf("the account is locked after 4 failures: %d", res.StatusCode)
	}
}

func TestLockoutIsTheOneOfTheDirectAPI(t *testing.T) {
	f := newFixture(t)
	base := f.form(t, "acme", f.request(t, "acme", ""), "", "")
	for i := 0; i < 5; i++ {
		if res := f.post(t, "acme", try0(base, "ada", "wrong"+strconv.Itoa(i))); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	res := f.post(t, "acme", try0(base, "ada", password))
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" || ssoCookie(res) != nil {
		t.Fatalf("locked account: %d, Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if !strings.Contains(res.body, `role="alert"`) || strings.Contains(res.body, "Retry") {
		t.Errorf("the page %s", res.body)
	}
	// The same account is locked for the direct API as well: one counter.
	_, err := f.auth.Authenticate(context.Background(), "acme", "ada", password, netip.Addr{})
	var limited *ratelimit.LimitedError
	if !asLimited(err, &limited) {
		t.Errorf("the direct API is not locked: %v", err)
	}
	// A locked sign-in is audited with its own reason, and the typed login not.
	var found bool
	for _, e := range f.events(t, "acme") {
		if e.Details["reason"] == "rate_limited" && e.Actor.Type == audit.Anonymous {
			found = true
		}
	}
	if !found {
		t.Error("the refusal is not audited")
	}
	// Another account is not affected.
	if res := f.post(t, "acme", try0(base, "sam@acme.com", "x")); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("another account: %d", res.StatusCode)
	}
}

func TestSignInsCountPerClientAddress(t *testing.T) {
	f := newFixture(t)
	base := f.form(t, "acme", f.request(t, "acme", ""), "", "")
	from := func(addr string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("X-Forwarded-For", "198.51.100.77, "+addr) }
	}
	// Twenty failures for different accounts from one address use up its limit.
	for i := 0; i < 20; i++ {
		f.post(t, "acme", try0(base, "user"+strconv.Itoa(i), "x"), from("203.0.113.9"))
	}
	if res := f.post(t, "acme", try0(base, "ada", password), from("203.0.113.9")); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("the address is not limited: %d", res.StatusCode)
	}
	// Another address is not. The header is read from the right: the first
	// address that is not a trusted proxy counts, so what the client wrote to
	// its left does not help it.
	if res := f.post(t, "acme", try0(base, "ada", password), from("203.0.113.10")); res.StatusCode != http.StatusSeeOther {
		t.Errorf("another address: %d", res.StatusCode)
	}
}

func TestFormsNeedTheirCSRFToken(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "")
	good := f.form(t, "acme", id, "ada", password)
	otherToken := fields(t, f.get(t, "acme", f.request(t, "acme", "")).body).Get("csrf")
	for name, csrf := range map[string]string{
		"missing":                        "",
		"garbage":                        "abc",
		"the token of another request":   otherToken,
		"the token with a letter change": flip(good.Get("csrf")),
	} {
		v := try0(good, "ada", password)
		v.Set("csrf", csrf)
		res := f.post(t, "acme", v)
		if res.StatusCode != http.StatusForbidden || ssoCookie(res) != nil || strings.Contains(res.body, "<form") {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	// The token of another tenant's request does not help either.
	cross := fields(t, f.get(t, "globex", f.request(t, "globex", "")).body)
	v := try0(good, "ada", password)
	v.Set("csrf", cross.Get("csrf"))
	if res := f.post(t, "acme", v); res.StatusCode != http.StatusForbidden {
		t.Errorf("a token of another tenant: %d", res.StatusCode)
	}
	// Nothing was signed in, counted or audited, and the request still works.
	if len(f.completed()) != 0 || len(f.events(t, "acme")) != 0 {
		t.Errorf("a refused form had effects: %d continuations, %d events", len(f.completed()), len(f.events(t, "acme")))
	}
	if res := f.post(t, "acme", good); res.StatusCode != http.StatusSeeOther {
		t.Errorf("the good form: %d", res.StatusCode)
	}
	// The request id must come in the body: the query string is not read.
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/login?request="+f.request(t, "acme", ""), strings.NewReader("login=ada&password="+password))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	if res := send(t, req); res.StatusCode != http.StatusForbidden {
		t.Errorf("a form without the fields: %d", res.StatusCode)
	}
}

func TestFormsComeFromTheSameOrigin(t *testing.T) {
	f := newFixture(t)
	good := f.form(t, "acme", f.request(t, "acme", ""), "ada", password)
	drop := func(names ...string) func(*http.Request) {
		return func(r *http.Request) {
			for _, n := range names {
				r.Header.Del(n)
			}
		}
	}
	set := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
	for name, mod := range map[string]func(*http.Request){
		"cross-site":         set("Sec-Fetch-Site", "cross-site"),
		"same-site":          set("Sec-Fetch-Site", "same-site"),
		"other origin":       set("Origin", "https://evil.example"),
		"null origin":        func(r *http.Request) { r.Header.Set("Origin", "null"); r.Header.Del("Sec-Fetch-Site") },
		"origin of the host": set("Origin", f.url),
		"no evidence":        drop("Origin", "Sec-Fetch-Site"),
	} {
		res := f.post(t, "acme", good, mod)
		if res.StatusCode != http.StatusForbidden || len(f.completed()) != 0 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	// Browsers that send only one of the headers are served.
	for name, mod := range map[string]func(*http.Request){
		"Origin only": drop("Sec-Fetch-Site"),
		"null Origin, as a browser sends it without a Referer": set("Origin", "null"),
		"fetch metadata only": drop("Origin"),
	} {
		v := f.form(t, "acme", f.request(t, "acme", ""), "ada", password)
		if res := f.post(t, "acme", v, mod); res.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
}

func TestFormsHaveToBeURLEncodedAndSmall(t *testing.T) {
	f := newFixture(t)
	good := f.form(t, "acme", f.request(t, "acme", ""), "ada", password)
	for name, c := range map[string]struct{ contentType, body string }{
		"json":      {"application/json", `{"login":"ada"}`},
		"multipart": {"multipart/form-data; boundary=x", "--x--"},
		"no type":   {"", good.Encode()},
		"too large": {"application/x-www-form-urlencoded", good.Encode() + "&x=" + strings.Repeat("a", 20<<10)},
		"bad query": {"application/x-www-form-urlencoded", "login=%zz"},
	} {
		req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme/login", strings.NewReader(c.body))
		if c.contentType != "" {
			req.Header.Set("Content-Type", c.contentType)
		}
		req.Header.Set("Origin", origin)
		res := send(t, req)
		if res.StatusCode != http.StatusBadRequest && res.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	if len(f.completed()) != 0 {
		t.Error("a bad form signed somebody in")
	}
}

func TestUserSuspendedAfterTheFormWasShownCannotSignIn(t *testing.T) {
	f := newFixture(t)
	good := f.form(t, "acme", f.request(t, "acme", ""), "ada", password)
	if _, err := f.pool.Exec(context.Background(), `UPDATE users SET state = 'suspended' WHERE id = $1`, f.ada.ID); err != nil {
		t.Fatal(err)
	}
	res := f.post(t, "acme", good)
	if res.StatusCode != http.StatusUnauthorized || ssoCookie(res) != nil || len(f.completed()) != 0 {
		t.Errorf("a suspended user: %d", res.StatusCode)
	}
}

func TestNothingSecretIsLogged(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "hinted@acme.com")
	form := f.form(t, "acme", id, "typed.login@acme.com", "very secret typed password")
	f.post(t, "acme", form)
	f.post(t, "acme", try0(form, "ada", password))
	f.post(t, "acme", try0(form, "ada", "another typed secret")) // the request is used up
	bad := try0(form, "ada", "x")
	bad.Set("csrf", "nope")
	f.post(t, "acme", bad)
	f.get(t, "acme", "garbage-id")
	logs := f.logs.String()
	for _, secret := range []string{id, form.Get("csrf"), "very secret typed password", password, "another typed secret", "typed.login", "hinted@acme.com", "ada@acme.com"} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log contains %q", secret)
		}
	}
	// The audit log either.
	for _, e := range f.events(t, "acme") {
		raw := e.Action + e.Target.ID + e.Actor.ID
		for k, v := range e.Details {
			raw += k + ":" + fmt.Sprint(v)
		}
		for _, secret := range []string{id, form.Get("csrf"), password, "typed.login"} {
			if strings.Contains(raw, secret) {
				t.Errorf("an audit event contains %q: %+v", secret, e)
			}
		}
	}
}

func TestPageIsUnavailableWithoutAnAuthorizationEndpoint(t *testing.T) {
	f := newFixture(t)
	pages := login.NewPages(login.Options{Store: f.store, PublicURL: publicURL, Logger: slog.New(slog.DiscardHandler)})
	id := f.request(t, "acme", "")
	for _, run := range []func(w http.ResponseWriter, r *http.Request){
		func(w http.ResponseWriter, r *http.Request) { pages.Show(w, r, "acme", publicURL+"/t/acme") },
		func(w http.ResponseWriter, r *http.Request) { pages.Submit(w, r, "acme", publicURL+"/t/acme") },
	} {
		w := httptest.NewRecorder()
		run(w, httptest.NewRequest(http.MethodGet, "/t/acme/login?request="+id, nil))
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "<form") {
			t.Errorf("answered %d", w.Code)
		}
	}
	// And the request was not touched.
	if _, err := f.store.Get(context.Background(), "acme", id); err != nil {
		t.Error(err)
	}
}

func asLimited(err error, target **ratelimit.LimitedError) bool {
	l, ok := err.(*ratelimit.LimitedError)
	*target = l
	return ok
}

// flip changes the first character of s.
func flip(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

func TestDatabaseFailuresAreAGenericError(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "")
	good := f.form(t, "acme", id, "ada", password)

	// The pages of a replica that lost its database.
	closed := newPool(t)
	closed.Close()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	broken := func(o login.Options) *login.Pages {
		o.PublicURL, o.CSRFKeys, o.Logger = publicURL, [][]byte{[]byte("0123456789abcdef0123456789abcdef")}, logger
		o.Authenticator, o.Audit, o.ClientIP = f.auth, audit.NewRecorder(f.pool, logger), clientip.New(nil)
		o.Pool, o.Second = f.pool, f.second
		o.Continue = func(http.ResponseWriter, *http.Request, login.Completed) { t.Error("continued") }
		return login.NewPages(o)
	}
	show := func(p *login.Pages) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		p.Show(w, httptest.NewRequest(http.MethodGet, "/t/acme/login?request="+id, nil), "acme", publicURL+"/t/acme")
		return w
	}
	if w := show(broken(login.Options{Store: login.NewStore(closed), SSO: f.sso})); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "closed") {
		t.Errorf("a page without a database: %d %s", w.Code, w.Body.String())
	}

	// Pages that read the request but cannot reach the session store: the form
	// is signed with the key above, so build it with the same pages.
	closedSSO, err := sso.NewService(closed, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	p := broken(login.Options{Store: f.store, SSO: closedSSO})
	var token string
	for _, m := range hidden.FindAllStringSubmatch(show(p).Body.String(), -1) {
		if m[1] == "csrf" {
			token = m[2]
		}
	}
	good.Set("csrf", token)
	body := good.Encode()
	req := httptest.NewRequest(http.MethodPost, "/t/acme/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", origin)
	// An unreadable cookie is only logged; the session cannot be made.
	req.AddCookie(&http.Cookie{Name: "__Secure-tugra_sso", Value: strings.Repeat("A", 43)})
	w := httptest.NewRecorder()
	p.Submit(w, req, "acme", publicURL+"/t/acme")
	if w.Code != http.StatusInternalServerError || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "<form") {
		t.Errorf("a sign-in without the session store: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(logs.String(), "cannot start the single sign-on session") || strings.Contains(logs.String(), id) || strings.Contains(logs.String(), password) {
		t.Errorf("log %s", logs.String())
	}
	// The request was not used up.
	if _, err := f.store.Get(context.Background(), "acme", id); err != nil {
		t.Error(err)
	}
}

func TestSignInFailuresOfTheBrowserDoNotFloodTheAuditLog(t *testing.T) {
	f := newFixture(t)
	base := f.form(t, "acme", f.request(t, "acme", ""), "", "")
	for i := 0; i < 100; i++ {
		f.post(t, "acme", try0(base, "user"+strconv.Itoa(i), "x"))
	}
	rows, summaries := 0, 0
	for _, e := range f.events(t, "acme") {
		if e.Action != "user.sign_in" || e.Outcome != audit.Failure {
			continue
		}
		rows++
		if e.Details["reason"] == "failures_not_recorded" {
			summaries++
		}
	}
	// The budget of the address, the start of its lockout and one summary, not a
	// row for each of the 100 requests.
	if max := ratelimit.AnonymousFailure.Source.Max + 3; rows > max || summaries != 1 {
		t.Errorf("%d rows, %d summaries", rows, summaries)
	}
}
