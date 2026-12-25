package phone_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/sms"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/token"
)

var ctx = context.Background()

const (
	secret = "a shared secret for the webhook"
	number = "+905551234567"
)

// received is one request that the webhook got.
type received struct {
	Body      []byte
	Signature string
	Message   sms.Message
}

// receiver is the webhook: it records what it gets and answers with a status
// that a test sets.
type receiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	got    []received
	status atomic.Int32
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	r := &receiver{}
	r.status.Store(http.StatusOK)
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var m sms.Message
		_ = json.Unmarshal(body, &m)
		r.mu.Lock()
		r.got = append(r.got, received{Body: body, Signature: req.Header.Get(sms.Header), Message: m})
		r.mu.Unlock()
		w.WriteHeader(int(r.status.Load()))
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) messages() []received {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]received(nil), r.got...)
}

// distinct is what a receiver that drops duplicates by request_id sees: the
// webhook is at-least-once, so a message can arrive twice.
func (r *receiver) distinct() []received {
	seen := map[string]bool{}
	var out []received
	for _, m := range r.messages() {
		if !seen[m.Message.RequestID] {
			seen[m.Message.RequestID] = true
			out = append(out, m)
		}
	}
	return out
}

var codePattern = regexp.MustCompile(`\b[0-9]{6}\b`)

// code returns the code of the last message.
func (r *receiver) code(t *testing.T) string {
	t.Helper()
	all := r.messages()
	if len(all) == 0 {
		t.Fatal("no message arrived")
	}
	return codePattern.FindString(all[len(all)-1].Message.Text)
}

type fixture struct {
	pool    *pgxpool.Pool
	box     *encrypt.Box
	hook    *receiver
	store   *sms.Store
	queue   *sms.Queue
	service *phone.Service
	sso     *sso.Service
	limiter *ratelimit.Limiter
	url     string
	tokens  map[string]string
	users   map[string]directory.User
	log     *bytes.Buffer
}

// newFixture starts the stack with a webhook that is not configured yet.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{log: &bytes.Buffer{}, tokens: map[string]string{}, users: map[string]directory.User{}}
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
	f.box, err = encrypt.New(make([]byte, 32))
	must(err)
	signing := keys.NewStore(pool, f.box)
	f.hook = newReceiver(t)
	policy, err := egress.ParsePolicy(nil, true)
	must(err)
	options := egress.Options{Purpose: sms.Purpose, Policy: policy}
	f.store = sms.NewStore(pool, f.box, options)
	f.queue = sms.NewQueue(sms.QueueOptions{Pool: pool, Store: f.store, Box: f.box, Sender: sms.NewSender(egress.NewClient(options)), Logger: logger})
	f.limiter = ratelimit.New(pool, f.box.Derive("ratelimit"))
	f.service = phone.New(phone.Options{Pool: pool, SMS: f.store, Queue: f.queue, Limiter: f.limiter, Key: f.box.Derive("phone-code"), Logger: logger})
	recorder := audit.NewRecorder(pool, logger)

	srv := httptest.NewUnstartedServer(nil)
	f.url = "http://" + srv.Listener.Addr().String()
	f.sso, err = sso.NewService(pool, f.url)
	must(err)
	pages := phone.NewPage(phone.PageOptions{
		Pool: pool, Service: f.service, SSO: f.sso, Audit: recorder, ClientIP: clientip.New(nil),
		PublicURL: f.url, CSRFKeys: f.box.DeriveAll("phone-csrf"), Logger: logger,
	})
	srv.Config.Handler = server.Handler(server.Options{
		Ready: pool.Ping, PublicURL: f.url, PublicKeys: signing.Public,
		API: api.New(pool, management.NewAuthenticator(pool, signing, logger), signing,
			api.Mail{Limiter: f.limiter}, nil, f.url, recorder, logger).WithPhones(f.service, f.store, sms.NewSender(egress.NewClient(options))).Handler(),
		AccountPhonePage: pages.Show, AccountPhoneSubmit: pages.Submit,
	}, logger)
	srv.Start()
	t.Cleanup(srv.Close)
	for _, tenant := range []string{directory.SystemTenant, "acme", "globex"} {
		if tenant != directory.SystemTenant {
			must(directory.CreateTenant(ctx, pool, tenant, tenant))
		}
		must(directory.CreateRole(ctx, pool, tenant, directory.Role{ID: "admins", Permissions: directory.ManagementPermissions}))
		must(directory.CreateClient(ctx, pool, tenant, directory.Client{ID: "admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
		must(directory.AssignClientRole(ctx, pool, tenant, "admin", "admins"))
		issuer := f.url + "/t/" + tenant
		if tenant == directory.SystemTenant {
			issuer = f.url + "/system"
		}
		signed, err := token.NewIssuer(signing).Access(ctx, tenant, issuer, token.Access{Subject: "admin", Audience: "tugra", ClientID: "admin"})
		must(err)
		f.tokens[tenant] = signed
	}
	for _, name := range []string{"ada", "bob"} {
		u, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Username: name}, Password: "correct horse battery"})
		must(err)
		f.users[name] = u
	}
	return f
}

// configure turns the feature on.
func (f *fixture) configure(t *testing.T) {
	t.Helper()
	if err := f.store.Put(ctx, sms.Settings{WebhookURL: f.hook.srv.URL + "/send", Secret: secret}); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) id(name string) pgtype.UUID { return f.users[name].ID }

// deliver sends what is in the queue, at once.
func (f *fixture) deliver(t *testing.T) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, `UPDATE sms_queue SET next_attempt_at = now()`); err != nil {
		t.Fatal(err)
	}
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// ask sends a code to ada at a number and returns it.
func (f *fixture) ask(t *testing.T, user, raw string) string {
	t.Helper()
	if _, err := f.service.Set(ctx, "acme", f.id(user), raw); err != nil {
		t.Fatal(err)
	}
	before := len(f.hook.distinct())
	if err := f.service.Send(ctx, "acme", f.id(user), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t)
	if len(f.hook.distinct()) != before+1 {
		t.Fatalf("%d messages, want one more", len(f.hook.distinct()))
	}
	return f.hook.code(t)
}

func TestNormalize(t *testing.T) {
	for raw, want := range map[string]string{
		"+905551234567":        "+905551234567",
		"+90 555 123 45 67":    "+905551234567",
		"+90 (555) 123-45.67":  "+905551234567",
		"+1 202 555 0143":      "+12025550143",
		"+4915112345678":       "+4915112345678",
		"+999999999999999":     "+999999999999999",
		"  +44 20 7946 0958  ": "+442079460958",
	} {
		got, err := phone.Normalize(raw)
		if want == "" {
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"", "0555 123 45 67", "905551234567", "+0905551234567", "+90", "+905551", "+9999999999999999", "+90 555 abc 45 67",
		"+90\n5551234567", "++905551234567", "+90 555+1234567", "+٩٠٥٥٥١٢٣٤٥٦٧", "+90555123456\x00", "tel:+905551234567", strings.Repeat("1", 40),
	} {
		if got, err := phone.Normalize(raw); err == nil || !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%q is accepted as %q", raw, got)
		}
	}
}

func TestTheFeatureIsOffWithoutAWebhook(t *testing.T) {
	f := newFixture(t)
	if f.service.Offered(ctx) {
		t.Fatal("offered")
	}
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); !errors.Is(err, sms.ErrNotConfigured) {
		t.Errorf("send: %v", err)
	}
	cookie := f.browser(t, "ada")
	if res := f.page(t, cookie); res.status != http.StatusNotFound || strings.Contains(res.body, "<form") {
		t.Errorf("page: %d", res.status)
	}
	if n := f.count(t, `SELECT count(*) FROM phone_codes`) + f.count(t, `SELECT count(*) FROM sms_queue`); n != 0 {
		t.Errorf("%d rows", n)
	}
	f.configure(t)
	if !f.service.Offered(ctx) {
		t.Fatal("not offered")
	}
	if res := f.page(t, cookie); res.status != http.StatusOK {
		t.Errorf("page with a webhook: %d", res.status)
	}
	if err := f.store.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if res := f.page(t, cookie); res.status != http.StatusNotFound {
		t.Errorf("page after the webhook is removed: %d", res.status)
	}
}

func TestTheWebhookGetsASignedBody(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	f.ask(t, "ada", "+90 555 123 45 67")
	got := f.hook.distinct()
	if len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	m := got[0]
	if m.Message.To != number || m.Message.Tenant != "acme" || m.Message.RequestID == "" || !codePattern.MatchString(m.Message.Text) {
		t.Errorf("%+v", m.Message)
	}
	var raw map[string]any
	if err := json.Unmarshal(m.Body, &raw); err != nil || len(raw) != 4 {
		t.Errorf("the body has fields besides to, text, tenant and request_id: %s", m.Body)
	}
	now := time.Now()
	if !sms.Verify(secret, m.Signature, m.Body, now, time.Minute) {
		t.Fatalf("the signature %q does not verify", m.Signature)
	}
	tampered := bytes.Replace(m.Body, []byte(number), []byte("+905559999999"), 1)
	for name, ok := range map[string]bool{
		"another body":   sms.Verify(secret, m.Signature, tampered, now, time.Minute),
		"another secret": sms.Verify("another secret of the receiver", m.Signature, m.Body, now, time.Minute),
		"a late request": sms.Verify(secret, m.Signature, m.Body, now.Add(time.Hour), time.Minute),
		"an early one":   sms.Verify(secret, m.Signature, m.Body, now.Add(-time.Hour), time.Minute),
		"no signature":   sms.Verify(secret, "", m.Body, now, time.Minute),
		"no digest":      sms.Verify(secret, "t=1", m.Body, now, time.Minute),
	} {
		if ok {
			t.Errorf("%s verifies", name)
		}
	}
	// The secret and the number are not in the log or in the queue in plain text.
	if strings.Contains(f.log.String(), secret) || strings.Contains(f.log.String(), number) {
		t.Errorf("the log holds a secret or a number:\n%s", f.log)
	}
}

func TestAMessageThatFailsIsTriedAgainWithTheSameRequestId(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	f.hook.status.Store(http.StatusBadGateway)
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t)
	f.deliver(t)
	if got := f.hook.messages(); len(got) != 2 || got[0].Message.RequestID != got[1].Message.RequestID {
		t.Fatalf("%d attempts", len(got))
	}
	if f.count(t, `SELECT count(*) FROM sms_queue`) != 1 {
		t.Fatal("a message that failed is gone")
	}
	f.hook.status.Store(http.StatusAccepted)
	f.deliver(t)
	if f.count(t, `SELECT count(*) FROM sms_queue`) != 0 || len(f.hook.messages()) != 3 {
		t.Errorf("sent: %d in the queue, %d attempts", f.count(t, `SELECT count(*) FROM sms_queue`), len(f.hook.messages()))
	}
	// The delivery of a message that never works ends: five attempts.
	f.hook.status.Store(http.StatusInternalServerError)
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	before := len(f.hook.messages())
	for range 8 {
		f.deliver(t)
	}
	if got := len(f.hook.messages()) - before; got != 5 || f.count(t, `SELECT count(*) FROM sms_queue`) != 0 {
		t.Errorf("%d attempts, %d left", got, f.count(t, `SELECT count(*) FROM sms_queue`))
	}
	if strings.Contains(f.log.String(), number) || strings.Contains(f.log.String(), secret) {
		t.Error("the log holds the number or the secret")
	}
}

func TestAMessageExpiresWithTheCode(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	f.hook.status.Store(http.StatusBadGateway)
	f.ask2(t)
	if _, err := f.pool.Exec(ctx, `UPDATE sms_queue SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if err := f.queue.DeliverDue(ctx); err != nil || len(f.hook.messages()) != 1 {
		t.Fatalf("an expired message is sent: %v", err)
	}
	if err := f.queue.Purge(ctx); err != nil || f.count(t, `SELECT count(*) FROM sms_queue`) != 0 {
		t.Fatalf("not purged: %v", err)
	}
}

// ask2 sets the number of ada and sends the code, without delivering it.
func (f *fixture) ask2(t *testing.T) {
	t.Helper()
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t)
}

func TestACodeVerifiesTheNumberOnce(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	n, err := f.service.Get(ctx, "acme", f.id("ada"))
	if err != nil || n.Verified || n.E164 != number {
		t.Fatalf("%+v %v", n, err)
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), wrongCode(code)); !errors.Is(err, phone.ErrInvalidCode) {
		t.Fatalf("a wrong code: %v", err)
	}
	// Someone else's code is a wrong code too.
	if err := f.service.Verify(ctx, "acme", f.id("bob"), code); !errors.Is(err, phone.ErrNoPhone) && !errors.Is(err, phone.ErrInvalidCode) {
		t.Fatalf("a code of another user: %v", err)
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code[:3]+" "+code[3:]); err != nil {
		t.Fatalf("the right code with a space: %v", err)
	}
	if n, _ := f.service.Get(ctx, "acme", f.id("ada")); !n.Verified {
		t.Fatal("not verified")
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); !errors.Is(err, phone.ErrInvalidCode) {
		t.Errorf("a code works twice: %v", err)
	}
	if f.count(t, `SELECT count(*) FROM phone_codes`) != 0 {
		t.Error("the code is still there")
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); !errors.Is(err, phone.ErrAlreadyVerified) {
		t.Errorf("send to a verified number: %v", err)
	}
	// Only a hash of the code is stored.
	f2 := f.ask(t, "bob", "+905559876543")
	var stored []byte
	if err := f.pool.QueryRow(ctx, `SELECT code_hash FROM phone_codes WHERE user_id = $1`, f.id("bob")).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte(f2)) || len(stored) != 32 {
		t.Error("the code is stored")
	}
}

func wrongCode(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func TestACodeIsDiscardedAfterFiveWrongTries(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	for i := range phone.MaxFailures {
		if err := f.service.Verify(ctx, "acme", f.id("ada"), wrongCode(code)); !errors.Is(err, phone.ErrInvalidCode) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); !errors.Is(err, phone.ErrInvalidCode) {
		t.Fatalf("the right code after five wrong ones: %v", err)
	}
	if n, _ := f.service.Get(ctx, "acme", f.id("ada")); n.Verified {
		t.Error("verified")
	}
	// Four wrong ones and the right one is fine.
	code = f.ask(t, "ada", number)
	f.clearLimits(t)
	for range phone.MaxFailures - 1 {
		_ = f.service.Verify(ctx, "acme", f.id("ada"), wrongCode(code))
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); err != nil {
		t.Errorf("four wrong tries use the code up: %v", err)
	}
}

func (f *fixture) clearLimits(t *testing.T) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, `DELETE FROM rate_limits`); err != nil {
		t.Fatal(err)
	}
}

func TestACodeExpiresAfterTenMinutes(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	var ttl time.Duration
	if err := f.pool.QueryRow(ctx, `SELECT expires_at - created_at FROM phone_codes`).Scan(&ttl); err != nil || ttl != 10*time.Minute || phone.TTL != 10*time.Minute {
		t.Fatalf("lives %v %v", ttl, err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE phone_codes SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); !errors.Is(err, phone.ErrInvalidCode) {
		t.Fatalf("an expired code: %v", err)
	}
	if err := f.service.Purge(ctx); err != nil || f.count(t, `SELECT count(*) FROM phone_codes`) != 0 {
		t.Fatalf("not purged: %v", err)
	}
}

func TestANewCodeEndsTheOldOne(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	old := f.ask(t, "ada", number)
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t)
	fresh := f.hook.code(t)
	if old != fresh {
		if err := f.service.Verify(ctx, "acme", f.id("ada"), old); !errors.Is(err, phone.ErrInvalidCode) {
			t.Errorf("the old code: %v", err)
		}
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), fresh); err != nil {
		t.Errorf("the new code: %v", err)
	}
}

func TestChangingTheNumberClearsTheVerification(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); err != nil {
		t.Fatal(err)
	}
	// The same number again, in another spelling, changes nothing.
	if n, err := f.service.Set(ctx, "acme", f.id("ada"), "+90 555 123 45 67"); err != nil || !n.Verified {
		t.Fatalf("the same number: %+v %v", n, err)
	}
	n, err := f.service.Set(ctx, "acme", f.id("ada"), "+905551112233")
	if err != nil || n.Verified || n.E164 != "+905551112233" {
		t.Fatalf("a new number: %+v %v", n, err)
	}
	if got, _ := f.service.Get(ctx, "acme", f.id("ada")); got.Verified || got.E164 != "+905551112233" {
		t.Errorf("stored: %+v", got)
	}
	// A code and a message that wait for the old number are gone, and a code
	// of the old number does not verify the new one.
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	stale := f.hook.code(t)
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), "+905553334455"); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM phone_codes`)+f.count(t, `SELECT count(*) FROM sms_queue`) != 0 {
		t.Error("a code or a message of the old number is left")
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), stale); !errors.Is(err, phone.ErrInvalidCode) {
		t.Errorf("a code of an old number: %v", err)
	}
	// A code is bound to its number even if the row was left behind.
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	code = f.hook.code(t)
	if _, err := f.pool.Exec(ctx, `UPDATE user_phones SET phone = '+905550000000' WHERE user_id = $1`, f.id("ada")); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); !errors.Is(err, phone.ErrInvalidCode) {
		t.Errorf("a code for another number: %v", err)
	}
}

func TestRemovingTheNumberAndLeavingTheUser(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Clear(ctx, "acme", f.id("ada")); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Clear(ctx, "acme", f.id("ada")); !errors.Is(err, phone.ErrNoPhone) {
		t.Errorf("clear twice: %v", err)
	}
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); !errors.Is(err, phone.ErrNoPhone) {
		t.Errorf("verify without a number: %v", err)
	}
	// Another user may have the number now.
	f.ask(t, "bob", number)
	// A deleted user keeps no number, a suspended one gets no message.
	if err := directory.SetState(ctx, f.pool, "acme", f.id("bob"), "suspended"); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM sms_queue`)+f.count(t, `SELECT count(*) FROM phone_codes`) != 0 {
		t.Error("a suspended user has a code or a message waiting")
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.id("bob"), "deleted"); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM user_phones WHERE tenant_id = 'acme'`) != 0 {
		t.Error("a deleted user keeps the number")
	}
	if _, err := f.service.Set(ctx, "acme", f.id("bob"), number); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("a number for a deleted user: %v", err)
	}
	if _, err := f.service.Set(ctx, "acme", pgtype.UUID{Bytes: [16]byte{1}, Valid: true}, number); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("a number for no user: %v", err)
	}
	if _, err := f.service.Set(ctx, directory.SystemTenant, f.id("ada"), number); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("a number in the system realm: %v", err)
	}
}

func TestOnlyOneUserVerifiesANumberAndNobodyCanTell(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	code := f.ask(t, "ada", number)
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); err != nil {
		t.Fatal(err)
	}
	// Bob can set the number, and asks for a code: the answer is the one of a
	// free number, and no message goes out.
	if _, err := f.service.Set(ctx, "acme", f.id("bob"), number); err != nil {
		t.Fatalf("set: %v", err)
	}
	before := len(f.hook.messages())
	if err := f.service.Send(ctx, "acme", f.id("bob"), netip.Addr{}); err != nil {
		t.Fatalf("send to a number that is taken: %v", err)
	}
	f.deliver(t)
	if len(f.hook.messages()) != before || f.count(t, `SELECT count(*) FROM phone_codes WHERE user_id = $1`, f.id("bob")) != 0 {
		t.Error("a code was made for a number that is taken")
	}
	for _, guess := range []string{code, wrongCode(code)} {
		if err := f.service.Verify(ctx, "acme", f.id("bob"), guess); !errors.Is(err, phone.ErrInvalidCode) {
			t.Errorf("verify %q: %v", guess, err)
		}
	}
	// The same number in another tenant is another matter.
	other, err := directory.CreateUser(ctx, f.pool, "globex", directory.NewUser{Profile: directory.Profile{Username: "cy"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Set(ctx, "globex", other.ID, number); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Send(ctx, "globex", other.ID, netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t)
	if err := f.service.Verify(ctx, "globex", other.ID, f.hook.code(t)); err != nil {
		t.Errorf("a number in another tenant: %v", err)
	}
	if f.count(t, `SELECT count(*) FROM user_phones WHERE verified`) != 2 {
		t.Error("two numbers are verified")
	}
}

func TestTwoUsersVerifyTheSameNumberAtOnce(t *testing.T) {
	for round := range 5 {
		f := newFixture(t)
		f.configure(t)
		codes := map[string]string{}
		for _, name := range []string{"ada", "bob"} {
			if _, err := f.service.Set(ctx, "acme", f.id(name), number); err != nil {
				t.Fatal(err)
			}
		}
		// Both got a code while the number was free.
		for _, name := range []string{"ada", "bob"} {
			if err := f.service.Send(ctx, "acme", f.id(name), netip.Addr{}); err != nil {
				t.Fatal(err)
			}
			f.deliver(t)
			codes[name] = f.hook.code(t)
		}
		var wg sync.WaitGroup
		results := map[string]error{}
		var mu sync.Mutex
		start := make(chan struct{})
		for name, code := range codes {
			wg.Go(func() {
				<-start
				err := f.service.Verify(ctx, "acme", f.id(name), code)
				mu.Lock()
				results[name] = err
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()
		wins := 0
		for name, err := range results {
			switch {
			case err == nil:
				wins++
			case !errors.Is(err, phone.ErrInvalidCode):
				t.Fatalf("round %d: %s: %v", round, name, err)
			}
		}
		if wins != 1 || f.count(t, `SELECT count(*) FROM user_phones WHERE verified AND tenant_id = 'acme'`) != 1 {
			t.Fatalf("round %d: %d users verified the number: %v", round, wins, results)
		}
		if f.count(t, `SELECT count(*) FROM phone_codes`) != 0 {
			t.Errorf("round %d: a code is left", round)
		}
	}
}

func TestSendingIsLimited(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	var limited *ratelimit.LimitedError
	for i := range 3 {
		if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); !errors.As(err, &limited) {
		t.Fatalf("a fourth code in an hour: %v", err)
	}
	if limited.RetryAfter <= 0 || limited.RetryAfter > time.Hour {
		t.Errorf("retry after %v", limited.RetryAfter)
	}
	f.deliver(t)
	if got := len(f.hook.messages()); got != 3 {
		t.Errorf("%d messages", got)
	}

	// Per number: other users cannot be made to send more messages to it.
	f.clearLimits(t)
	for _, name := range []string{"ada", "bob"} {
		if _, err := f.service.Set(ctx, "acme", f.id(name), "+905557776655"); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		if err := f.service.Send(ctx, "acme", f.id(map[bool]string{true: "ada", false: "bob"}[i%2 == 0]), netip.Addr{}); err != nil {
			t.Fatalf("number send %d: %v", i, err)
		}
	}
	if err := f.service.Send(ctx, "acme", f.id("bob"), netip.Addr{}); !errors.As(err, &limited) || limited.Counter != "address" {
		t.Errorf("a fourth message to one number: %v", err)
	}

	// Per IP address.
	f.clearLimits(t)
	source := netip.MustParseAddr("192.0.2.7")
	for i := range 10 {
		if _, err := f.service.Set(ctx, "acme", f.id("ada"), "+9055500000"+string(rune('0'+i))+"1"); err != nil {
			t.Fatal(err)
		}
		if err := f.service.Send(ctx, "acme", f.id("ada"), source); err != nil && !errors.As(err, &limited) {
			t.Fatal(err)
		}
	}
	var counters []string
	for range 2 {
		err := f.service.Send(ctx, "acme", f.id("bob"), source)
		if errors.As(err, &limited) {
			counters = append(counters, limited.Counter)
		}
	}
	if len(counters) == 0 {
		t.Error("an IP address can send as many codes as it likes")
	}
	// Another address is not held up by it.
	if err := f.service.Send(ctx, "acme", f.id("bob"), netip.MustParseAddr("192.0.2.8")); err != nil {
		var l *ratelimit.LimitedError
		if errors.As(err, &l) && l.Counter == "ip" {
			t.Errorf("another address: %v", err)
		}
	}
}

func TestTheDailyCapsHold(t *testing.T) {
	f := newFixture(t)
	for name, purpose := range map[string]ratelimit.Purpose{"daily": ratelimit.PhoneCodeDaily} {
		who := ratelimit.Subjects{User: "u", Address: "+905550000000", Source: netip.MustParseAddr("192.0.2.9")}
		var limited *ratelimit.LimitedError
		n := 0
		for ; n < 100; n++ {
			if _, err := f.limiter.Allow(ctx, purpose, "acme", who); err != nil {
				if !errors.As(err, &limited) {
					t.Fatal(err)
				}
				break
			}
		}
		if n != 10 {
			t.Errorf("%s: %d codes before the cap, want 10 for one user", name, n)
		}
	}
	// The tenant cap holds many users and numbers together.
	var limited *ratelimit.LimitedError
	n := 0
	for ; n < 2000; n++ {
		who := ratelimit.Subjects{User: "user-" + string(rune('a'+n%26)) + string(rune('a'+n/26%26)) + string(rune('a'+n/676)), Address: "+9055500" + string(rune('0'+n/100%10)) + string(rune('0'+n/10%10)) + string(rune('0'+n%10)) + "1"}
		if _, err := f.limiter.Allow(ctx, ratelimit.PhoneCodeDaily, "globex", who); err != nil {
			if !errors.As(err, &limited) || limited.Counter != "tenant" {
				t.Fatalf("%d: %v", n, err)
			}
			break
		}
	}
	if n != 1000 {
		t.Errorf("%d codes in a day for a tenant, want 1000", n)
	}
}

func TestTriesAreLimitedWhateverTheCode(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	var limited *ratelimit.LimitedError
	n := 0
	for ; n < 100; n++ {
		if err := f.service.Verify(ctx, "acme", f.id("ada"), "123456"); errors.As(err, &limited) {
			break
		}
	}
	if n != 20 {
		t.Errorf("%d tries before the limit, want 20", n)
	}
}

func TestTheSecretIsStoredEncrypted(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	var raw []byte
	if err := f.pool.QueryRow(ctx, `SELECT secret FROM sms_settings`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("the secret is stored in plain text")
	}
	got, err := f.store.Effective(ctx)
	if err != nil || got.Secret != secret {
		t.Fatalf("%v", err)
	}
	// A queued payload holds the number and the code, encrypted.
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := f.pool.QueryRow(ctx, `SELECT payload FROM sms_queue`).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte(number)) || bytes.Contains(payload, []byte("code")) {
		t.Error("the payload is stored in plain text")
	}
	// A key that is not the current one: both are moved to it.
	next, err := encrypt.New(bytes.Repeat([]byte{7}, 32), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	store := sms.NewStore(f.pool, next, egress.Options{})
	queue := sms.NewQueue(sms.QueueOptions{Pool: f.pool, Store: store, Box: next, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, s := range []interface {
		Pending(context.Context) (int64, error)
		Reencrypt(context.Context) (int, error)
		Unreadable(context.Context) (int64, error)
	}{store, queue} {
		if n, err := s.Pending(ctx); err != nil || n != 1 {
			t.Fatalf("pending %d %v", n, err)
		}
		if n, err := s.Reencrypt(ctx); err != nil || n != 1 {
			t.Fatalf("moved %d %v", n, err)
		}
		if n, err := s.Pending(ctx); err != nil || n != 0 {
			t.Fatalf("pending after %d %v", n, err)
		}
		if n, err := s.Unreadable(ctx); err != nil || n != 0 {
			t.Fatalf("unreadable %d %v", n, err)
		}
	}
	if got, err := store.Effective(ctx); err != nil || got.Secret != secret {
		t.Errorf("the secret after the move: %v", err)
	}
	// With neither key, nothing can read them.
	stranger, _ := encrypt.New(bytes.Repeat([]byte{9}, 32))
	if n, err := sms.NewStore(f.pool, stranger, egress.Options{}).Unreadable(ctx); err != nil || n != 1 {
		t.Errorf("unreadable under a stranger key: %d %v", n, err)
	}
}

func TestTheWebhookUrlFollowsTheOutgoingRules(t *testing.T) {
	f := newFixture(t)
	strict := sms.NewStore(f.pool, f.box, egress.Options{Purpose: sms.Purpose})
	for _, raw := range []string{
		"http://example.com/hook", "https://user:pass@example.com/hook", "https://example.com/hook#frag", "ftp://example.com/hook",
		"https://localhost/hook", "https://example.com:8443/hook", "", "not a url",
		"https://example.com/" + strings.Repeat("a", sms.MaxURL),
	} {
		if err := strict.Put(ctx, sms.Settings{WebhookURL: raw, Secret: secret}); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for _, s := range []string{"", "short", strings.Repeat("s", sms.MaxSecret+1), "a secret with a\nline"} {
		if err := strict.Put(ctx, sms.Settings{WebhookURL: "https://sms.example.com/hook", Secret: s}); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("secret %q: %v", s, err)
		}
	}
	if err := strict.Put(ctx, sms.Settings{WebhookURL: "https://sms.example.com/hook", Secret: secret}); err != nil {
		t.Fatal(err)
	}
	// An address that the installation lists is allowed.
	policy, err := egress.ParsePolicy([]string{"10.0.0.0/8"}, false)
	if err != nil {
		t.Fatal(err)
	}
	listed := sms.NewStore(f.pool, f.box, egress.Options{Purpose: sms.Purpose, Policy: policy})
	if err := listed.Put(ctx, sms.Settings{WebhookURL: "https://10.0.0.5/hook"}); err != nil {
		t.Errorf("a listed network with the stored secret: %v", err)
	}
	// An address that is private is refused when the message is sent, even if
	// it was saved.
	f.configure(t)
	blocked := sms.NewSender(egress.NewClient(egress.Options{Purpose: sms.Purpose}))
	for _, raw := range []string{"https://10.0.0.5/hook", "https://169.254.169.254/latest", "https://[::1]/hook"} {
		var refused *sms.SendError
		err := blocked.Send(ctx, sms.Settings{WebhookURL: raw, Secret: secret}, sms.Message{To: number, Text: "x", Tenant: "acme", RequestID: "r"})
		if !errors.As(err, &refused) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	err = blocked.Send(ctx, sms.Settings{WebhookURL: f.hook.srv.URL + "/send", Secret: secret}, sms.Message{To: number, Text: "x", Tenant: "acme", RequestID: "r"})
	var se *sms.SendError
	if !errors.As(err, &se) || len(f.hook.messages()) != 0 {
		t.Errorf("a loopback webhook without the policy: %v, %d messages", err, len(f.hook.messages()))
	}
}

func TestWithoutAStoredSecretOneIsRequired(t *testing.T) {
	f := newFixture(t)
	if err := f.store.Put(ctx, sms.Settings{WebhookURL: f.hook.srv.URL}); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("no secret yet: %v", err)
	}
	f.configure(t)
	if err := f.store.Put(ctx, sms.Settings{WebhookURL: f.hook.srv.URL + "/other"}); err != nil {
		t.Fatal(err)
	}
	if got, err := f.store.Effective(ctx); err != nil || got.Secret != secret || !strings.HasSuffix(got.WebhookURL, "/other") {
		t.Errorf("%+v %v", got, err)
	}
}

// page helpers

type response struct {
	status int
	body   string
	header http.Header
}

func send(t *testing.T, req *http.Request) response {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return response{res.StatusCode, html.UnescapeString(string(body)), res.Header}
}

func (f *fixture) browser(t *testing.T, name string) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if _, err := f.sso.Establish(ctx, w, "acme", f.id(name)); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

func (f *fixture) page(t *testing.T, cookie *http.Cookie) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/acme"+phone.Path, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return send(t, req)
}

func (f *fixture) post(t *testing.T, cookie *http.Cookie, form url.Values, mods ...func(*http.Request)) response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.url+"/t/acme"+phone.Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", f.url)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	for _, m := range mods {
		m(req)
	}
	return send(t, req)
}

var csrfPattern = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (f *fixture) csrf(t *testing.T, cookie *http.Cookie) string {
	t.Helper()
	res := f.page(t, cookie)
	m := csrfPattern.FindStringSubmatch(res.body)
	if m == nil {
		t.Fatalf("no token: %d\n%s", res.status, res.body)
	}
	return m[1]
}

func (f *fixture) act(t *testing.T, cookie *http.Cookie, action string, more ...string) response {
	t.Helper()
	form := url.Values{"csrf": {f.csrf(t, cookie)}, "action": {action}}
	for i := 0; i+1 < len(more); i += 2 {
		form.Set(more[i], more[i+1])
	}
	return f.post(t, cookie, form)
}

func TestTheAccountPageAddsAndVerifiesANumber(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	cookie := f.browser(t, "ada")
	res := f.page(t, cookie)
	if res.status != http.StatusOK || res.header.Get("Cache-Control") != "no-store" || res.header.Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(res.body, `name="phone"`) || strings.Contains(res.body, `name="code"`) {
		t.Fatalf("%d %v\n%s", res.status, res.header, res.body)
	}
	if strings.Contains(strings.ToLower(res.body), "<script") {
		t.Error("script")
	}
	if res := f.act(t, cookie, "set", "phone", "0555 not a number"); res.status != http.StatusBadRequest || !strings.Contains(res.body, `role="alert"`) {
		t.Errorf("a bad number: %d", res.status)
	}
	res = f.act(t, cookie, "set", "phone", "+90 555 123 45 67")
	if res.status != http.StatusOK || !strings.Contains(res.body, number) || !strings.Contains(res.body, "not verified") || !strings.Contains(res.body, `name="code"`) {
		t.Fatalf("set: %d\n%s", res.status, res.body)
	}
	res = f.act(t, cookie, "send")
	if res.status != http.StatusOK || !strings.Contains(res.body, "on its way") {
		t.Fatalf("send: %d\n%s", res.status, res.body)
	}
	f.deliver(t)
	code := f.hook.code(t)
	if res := f.act(t, cookie, "verify", "code", wrongCode(code)); res.status != http.StatusUnauthorized || !strings.Contains(res.body, "not right") {
		t.Errorf("a wrong code: %d", res.status)
	}
	res = f.act(t, cookie, "verify", "code", code)
	if res.status != http.StatusOK || !strings.Contains(res.body, "is verified") || strings.Contains(res.body, `name="code"`) {
		t.Fatalf("verify: %d\n%s", res.status, res.body)
	}
	if res := f.act(t, cookie, "send"); res.status != http.StatusConflict {
		t.Errorf("send for a verified number: %d", res.status)
	}
	if res := f.act(t, cookie, "set", "phone", "+905551112233"); !strings.Contains(res.body, "not verified yet") {
		t.Errorf("a new number stays verified:\n%s", res.body)
	}
	if res := f.act(t, cookie, "remove"); res.status != http.StatusOK || strings.Contains(res.body, "+905551112233") {
		t.Errorf("remove: %d", res.status)
	}
	if res := f.act(t, cookie, "remove"); res.status != http.StatusConflict {
		t.Errorf("remove again: %d", res.status)
	}
	// The number is in no event.
	rows, err := f.pool.Query(ctx, `SELECT action, outcome, details::text FROM audit_events WHERE action LIKE 'user.phone%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var action, outcome, details string
		if err := rows.Scan(&action, &outcome, &details); err != nil {
			t.Fatal(err)
		}
		seen[action+" "+outcome] = true
		if strings.Contains(details, "+90") || strings.Contains(details, code) {
			t.Errorf("%s holds a number or a code: %s", action, details)
		}
	}
	for _, want := range []string{"user.phone_set success", "user.phone_set failure", "user.phone_verify_request success", "user.phone_verify failure", "user.phone_verify success", "user.phone_remove success"} {
		if !seen[want] {
			t.Errorf("no event %q (have %v)", want, seen)
		}
	}
}

func TestTheAccountPageIsGuarded(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	cookie := f.browser(t, "ada")
	token := f.csrf(t, cookie)
	form := url.Values{"csrf": {token}, "action": {"set"}, "phone": {number}}
	for name, res := range map[string]response{
		"no session":      f.post(t, nil, form),
		"another origin":  f.post(t, cookie, form, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }),
		"no token":        f.post(t, cookie, url.Values{"action": {"set"}, "phone": {number}}),
		"a wrong token":   f.post(t, cookie, url.Values{"csrf": {token + "x"}, "action": {"set"}, "phone": {number}}),
		"another session": f.post(t, f.browser(t, "bob"), form),
		"a bad action":    f.post(t, cookie, url.Values{"csrf": {token}, "action": {"erase"}}),
		"not a form":      f.post(t, cookie, form, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }),
		"a big form":      f.post(t, cookie, url.Values{"csrf": {token}, "action": {"set"}, "phone": {strings.Repeat("1", 8<<10)}}),
	} {
		if res.status < 400 || res.status == http.StatusOK {
			t.Errorf("%s: %d", name, res.status)
		}
	}
	if f.count(t, `SELECT count(*) FROM user_phones`) != 0 {
		t.Error("a refused form set a number")
	}
	if res := f.page(t, nil); res.status != http.StatusUnauthorized {
		t.Errorf("no session: %d", res.status)
	}
	// Another tenant's session is no session here.
	req, _ := http.NewRequest(http.MethodGet, f.url+"/t/globex"+phone.Path, nil)
	req.AddCookie(cookie)
	if res := send(t, req); res.status == http.StatusOK {
		t.Errorf("a session of another tenant: %d", res.status)
	}
	// The pages are not served when the tenant turns the account pages off.
	if _, err := f.pool.Exec(ctx, `UPDATE tenants SET account_page = 'off' WHERE id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if res := f.page(t, cookie); res.status != http.StatusNotFound {
		t.Errorf("account pages off: %d", res.status)
	}
	_ = login.HomePath
}
