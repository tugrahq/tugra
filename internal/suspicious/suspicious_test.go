package suspicious_test

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/suspicious"
)

const (
	firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
	chrome  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
)

type told struct{ network, browser string }

// notifier records the notices.
type notifier struct {
	mu   sync.Mutex
	sent []told
}

func (n *notifier) UnusualSignIn(_ context.Context, _ string, _ pgtype.UUID, network, browser string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, told{network, browser})
}

func (n *notifier) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.sent)
}

type fixture struct {
	pool     *pgxpool.Pool
	detector *suspicious.Detector
	notice   *notifier
	ada      directory.User
	observed []string
}

func newFixture(t *testing.T, mode directory.SuspiciousSignInPolicy) *fixture {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	f := &fixture{pool: pool, notice: &notifier{}}
	f.ada, err = directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "ada@acme.com"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	f.setMode(t, mode)
	f.detector = suspicious.New(suspicious.Options{
		Pool: pool, Audit: audit.NewRecorder(pool, logger), Notice: f.notice, Logger: logger,
		Observe: func(action string) { f.observed = append(f.observed, action) },
	})
	return f
}

func (f *fixture) setMode(t *testing.T, mode directory.SuspiciousSignInPolicy) {
	t.Helper()
	s := directory.DefaultSettings
	s.SuspiciousSignIn = mode
	if err := directory.UpdateSettings(context.Background(), f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
}

// signIn is a completed sign-in of ada from ip with the browser ua.
func (f *fixture) signIn(ip, ua string) {
	ctx := suspicious.WithClient(context.Background(), suspicious.ParseClient(ip, ua))
	f.detector.SignedIn(ctx, "acme", f.ada.ID, []string{"pwd"})
}

func (f *fixture) unusual(t *testing.T) []audit.Stored {
	t.Helper()
	events, err := audit.Query(context.Background(), f.pool, "acme", audit.Filter{Action: suspicious.Action}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

func (f *fixture) contexts(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sign_in_contexts`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestFirstSignInIsNotUnusual(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	if len(f.unusual(t)) != 0 || f.notice.count() != 0 || f.contexts(t) != 1 {
		t.Errorf("events %d, notices %d, contexts %d", len(f.unusual(t)), f.notice.count(), f.contexts(t))
	}
}

func TestSameNetworkAndBrowserIsNotUnusual(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	// Another address of the same /24, the same family with another version.
	f.signIn("203.0.113.200", "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0")
	if len(f.unusual(t)) != 0 || f.notice.count() != 0 || f.contexts(t) != 1 {
		t.Errorf("events %d, notices %d, contexts %d", len(f.unusual(t)), f.notice.count(), f.contexts(t))
	}
}

func TestChangedNetworkOrBrowserIsUnusualAndNoticedOncePerContext(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)

	f.signIn("198.51.100.9", firefox) // another network
	events := f.unusual(t)
	if len(events) != 1 || events[0].Outcome != audit.Success || events[0].Actor.ID != f.ada.Subject() || events[0].Target.ID != f.ada.Subject() {
		t.Fatalf("%+v", events)
	}
	if got := events[0].Details["signals"]; !slices.Equal(anyStrings(got), []string{suspicious.NewContext}) || events[0].Details["action"] != "notify" {
		t.Errorf("details %v", events[0].Details)
	}
	if f.notice.count() != 1 || f.notice.sent[0] != (told{"198.51.100.0/24", "Firefox on Linux"}) {
		t.Errorf("notices %+v", f.notice.sent)
	}

	// The same context again is known now: no second event, no second notice.
	f.signIn("198.51.100.77", firefox)
	if len(f.unusual(t)) != 1 || f.notice.count() != 1 {
		t.Errorf("events %d, notices %d", len(f.unusual(t)), f.notice.count())
	}

	f.signIn("203.0.113.5", chrome) // another browser
	if len(f.unusual(t)) != 2 || f.notice.count() != 2 || f.notice.sent[1] != (told{"203.0.113.0/24", "Chrome on Windows"}) {
		t.Errorf("events %d, notices %+v", len(f.unusual(t)), f.notice.sent)
	}
	if f.contexts(t) != 3 || !slices.Equal(f.observed, []string{"notify", "notify"}) {
		t.Errorf("contexts %d, counted %v", f.contexts(t), f.observed)
	}
}

// The event and the notice hold no address.
func TestTheEventHoldsNoAddress(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	f.signIn("198.51.100.9", chrome)
	for _, e := range f.unusual(t) {
		for k, v := range e.Details {
			if s, ok := v.(string); ok && (s == "198.51.100.9" || s == "198.51.100.0/24") {
				t.Errorf("%s holds the address: %v", k, s)
			}
		}
	}
	var raw string
	if err := f.pool.QueryRow(context.Background(), `SELECT details::text FROM audit_events WHERE action = $1`, suspicious.Action).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"198.51.100", "Chrome", "Windows"} {
		if contains(raw, bad) {
			t.Errorf("the event holds %q: %s", bad, raw)
		}
	}
}

func TestOffStoresNothing(t *testing.T) {
	f := newFixture(t, directory.SuspiciousOff)
	f.signIn("203.0.113.5", firefox)
	f.signIn("198.51.100.9", chrome)
	if f.contexts(t) != 0 || len(f.unusual(t)) != 0 || f.notice.count() != 0 {
		t.Errorf("contexts %d, events %d, notices %d", f.contexts(t), len(f.unusual(t)), f.notice.count())
	}
}

// A sign-in about which nothing is known, such as a direct API call without the
// address and the browser of the end user, has nothing to compare.
func TestNothingKnownAboutTheClient(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	f.detector.SignedIn(context.Background(), "acme", f.ada.ID, nil)
	f.signIn("", "")
	f.signIn("not an address", "")
	if f.contexts(t) != 1 || len(f.unusual(t)) != 0 {
		t.Errorf("contexts %d, events %d", f.contexts(t), len(f.unusual(t)))
	}
}

func TestAnAddressAloneOrABrowserAloneIsAContext(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", "")
	f.signIn("203.0.113.6", "")
	if len(f.unusual(t)) != 0 {
		t.Fatal("the same network without a browser is unusual")
	}
	f.signIn("198.51.100.1", "")
	if len(f.unusual(t)) != 1 {
		t.Errorf("events %d", len(f.unusual(t)))
	}
	f.signIn("", firefox)
	if len(f.unusual(t)) != 2 {
		t.Errorf("a browser without an address is not a new context: %d", len(f.unusual(t)))
	}
}

func TestIPv6UsesThe48(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("2001:db8:1:1::1", firefox)
	f.signIn("2001:db8:1:ffff::9", firefox)
	if len(f.unusual(t)) != 0 {
		t.Fatal("the same /48 is unusual")
	}
	f.signIn("2001:db8:2::1", firefox)
	if len(f.unusual(t)) != 1 {
		t.Errorf("events %d", len(f.unusual(t)))
	}
}

func TestRetention(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	// Not used for 91 days: the history is gone, so this is a first sign-in.
	f.exec(t, `UPDATE sign_in_contexts SET last_seen = now() - interval '91 days'`)
	f.signIn("198.51.100.9", chrome)
	if len(f.unusual(t)) != 0 || f.contexts(t) != 1 {
		t.Errorf("events %d, contexts %d", len(f.unusual(t)), f.contexts(t))
	}
	// A context that is still within 90 days stays a known one.
	f.exec(t, `UPDATE sign_in_contexts SET last_seen = now() - interval '89 days'`)
	f.signIn("198.51.100.20", chrome)
	if len(f.unusual(t)) != 0 {
		t.Errorf("a known context of 89 days ago is unusual")
	}
	// The one that ran out counts as unseen when it comes back after other history.
	f.signIn("203.0.113.5", firefox)
	if len(f.unusual(t)) != 1 {
		t.Errorf("events %d", len(f.unusual(t)))
	}
}

func TestAtMostTwentyContextsAreKept(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	for i := range 25 {
		f.signIn(netip.AddrFrom4([4]byte{198, 51, byte(i), 1}).String(), firefox)
		// Older first, so that the oldest are the first ones.
		f.exec(t, `UPDATE sign_in_contexts SET last_seen = now() - make_interval(mins => $1::int) WHERE network = $2`, 100-i, netip.AddrFrom4([4]byte{198, 51, byte(i), 0}).String()+"/24")
	}
	if got := f.contexts(t); got != suspicious.MaxContexts {
		t.Fatalf("%d contexts, want %d", got, suspicious.MaxContexts)
	}
	var oldest int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM sign_in_contexts WHERE network IN ('198.51.0.0/24', '198.51.1.0/24', '198.51.2.0/24', '198.51.3.0/24', '198.51.4.0/24')`).Scan(&oldest); err != nil {
		t.Fatal(err)
	}
	if oldest != 0 {
		t.Errorf("%d of the five oldest are still there", oldest)
	}
}

func TestWrongCodesBeforeASignInAreASignalOfTheirOwn(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	record := audit.NewRecorder(f.pool, slog.New(slog.DiscardHandler))
	wrong := func() {
		record.Record(context.Background(), audit.Event{
			Tenant: "acme", Action: "user.mfa_verify", Outcome: audit.Failure,
			Actor: audit.Actor{Type: audit.User, ID: f.ada.Subject(), Realm: "acme"}, Target: audit.Target{Type: "user", ID: f.ada.Subject()},
			Details: map[string]any{"reason": "invalid_code"},
		})
	}
	wrong()
	wrong()
	f.signIn("203.0.113.5", firefox)
	if len(f.unusual(t)) != 0 {
		t.Fatal("two wrong codes are a signal")
	}
	wrong()
	f.signIn("203.0.113.5", firefox) // a known context, and still unusual
	events := f.unusual(t)
	if len(events) != 1 || !slices.Equal(anyStrings(events[0].Details["signals"]), []string{suspicious.WrongCodesSignal}) || f.notice.count() != 1 {
		t.Fatalf("%+v, notices %d", events, f.notice.count())
	}
	// Codes of another account, or too long ago, are not this one's signal.
	f.exec(t, `UPDATE audit_events SET at = now() - interval '1 hour' WHERE action = 'user.mfa_verify'`)
	f.signIn("203.0.113.5", firefox)
	if len(f.unusual(t)) != 1 {
		t.Errorf("old wrong codes count: %d", len(f.unusual(t)))
	}
}

func TestSignInAfterAPasswordResetFromANewContext(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	audit.NewRecorder(f.pool, slog.New(slog.DiscardHandler)).Record(context.Background(), audit.Event{
		Tenant: "acme", Action: "user.password_reset", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.User, ID: f.ada.Subject(), Realm: "acme"}, Target: audit.Target{Type: "user", ID: f.ada.Subject()},
	})
	f.signIn("203.0.113.5", firefox) // the same context: a reset alone is no signal
	if len(f.unusual(t)) != 0 {
		t.Fatal("a reset alone is a signal")
	}
	f.signIn("198.51.100.9", chrome)
	events := f.unusual(t)
	if len(events) != 1 || !slices.Equal(anyStrings(events[0].Details["signals"]), []string{suspicious.NewContext, suspicious.AfterReset}) {
		t.Fatalf("%+v", events)
	}
}

func TestStepUp(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, directory.SuspiciousStepUp)
	as := func(ip, ua string) context.Context { return suspicious.WithClient(ctx, suspicious.ParseClient(ip, ua)) }
	ask := func(c context.Context) bool {
		t.Helper()
		got, err := f.detector.StepUp(c, "acme", f.ada.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if ask(as("203.0.113.5", firefox)) {
		t.Error("a user without history is asked")
	}
	f.signIn("203.0.113.5", firefox)
	if ask(as("203.0.113.9", firefox)) {
		t.Error("a known context is asked")
	}
	if !ask(as("198.51.100.9", firefox)) || !ask(as("203.0.113.9", chrome)) {
		t.Error("an unseen context is not asked")
	}
	if ask(ctx) {
		t.Error("a request without a client is asked")
	}
	if f.contexts(t) != 1 {
		t.Errorf("the question stored a context: %d", f.contexts(t))
	}
	// Only the setting step_up asks.
	f.setMode(t, directory.SuspiciousNotify)
	if ask(as("198.51.100.9", firefox)) {
		t.Error("notify asks for the second factor")
	}
	f.setMode(t, directory.SuspiciousOff)
	if ask(as("198.51.100.9", firefox)) {
		t.Error("off asks for the second factor")
	}
	// Under step_up the sign-in is also noticed, and counted with its action.
	f.setMode(t, directory.SuspiciousStepUp)
	f.signIn("198.51.100.9", firefox)
	if f.notice.count() != 1 || !slices.Equal(f.observed, []string{"step_up"}) {
		t.Errorf("notices %d, counted %v", f.notice.count(), f.observed)
	}
	var none *suspicious.Detector
	if got, err := none.StepUp(ctx, "acme", f.ada.ID); got || err != nil {
		t.Errorf("a nil detector asks: %v %v", got, err)
	}
	none.SignedIn(ctx, "acme", f.ada.ID, nil)
}

func TestContextsGoWithTheUser(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	f.signIn("198.51.100.9", chrome)
	if f.contexts(t) != 2 {
		t.Fatalf("%d contexts", f.contexts(t))
	}
	f.exec(t, `DELETE FROM users WHERE tenant_id = 'acme' AND id = $1`, f.ada.ID)
	if f.contexts(t) != 0 {
		t.Errorf("%d contexts of a deleted user remain", f.contexts(t))
	}
}

func TestPurgeRemovesOldContextsAndThoseOfDeletedUsers(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, directory.SuspiciousNotify)
	bob, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "bob@acme.com"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	f.signIn("203.0.113.5", firefox)
	f.signIn("198.51.100.9", chrome)
	f.detector.SignedIn(suspicious.WithClient(ctx, suspicious.ParseClient("203.0.113.5", firefox)), "acme", bob.ID, nil)
	if f.contexts(t) != 3 {
		t.Fatalf("%d contexts", f.contexts(t))
	}
	if err := suspicious.Purge(ctx, f.pool); err != nil || f.contexts(t) != 3 {
		t.Fatalf("%v: a purge removed a current context: %d", err, f.contexts(t))
	}
	f.exec(t, `UPDATE sign_in_contexts SET last_seen = now() - interval '91 days' WHERE network = '198.51.100.0/24'`)
	f.exec(t, `UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL, name = '', metadata = '{}' WHERE tenant_id = 'acme' AND id = $1`, bob.ID)
	if err := suspicious.Purge(ctx, f.pool); err != nil || f.contexts(t) != 1 {
		t.Errorf("%v: %d contexts, want only ada's current one", err, f.contexts(t))
	}
}

func TestSettingIsValidatedAndKept(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, directory.SuspiciousOff)
	s := directory.DefaultSettings
	s.SuspiciousSignIn = "sometimes"
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err == nil {
		t.Error("an unknown value is accepted")
	}
	f.setMode(t, directory.SuspiciousStepUp)
	// An empty value keeps the current one.
	s.SuspiciousSignIn = ""
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if got, err := directory.GetSuspiciousSignIn(ctx, f.pool, "acme"); err != nil || got != directory.SuspiciousStepUp {
		t.Errorf("%q %v", got, err)
	}
	if got, err := directory.GetSettings(ctx, f.pool, "acme"); err != nil || got.SuspiciousSignIn != directory.SuspiciousStepUp {
		t.Errorf("%q %v", got.SuspiciousSignIn, err)
	}
	if _, err := directory.GetSuspiciousSignIn(ctx, f.pool, "nowhere"); err == nil {
		t.Error("an unknown tenant has the setting")
	}
}

func TestAKnownContextKeepsItsFirstTimeAndRenewsTheLastOne(t *testing.T) {
	f := newFixture(t, directory.SuspiciousNotify)
	f.signIn("203.0.113.5", firefox)
	f.exec(t, `UPDATE sign_in_contexts SET first_seen = now() - interval '10 days', last_seen = now() - interval '10 days'`)
	f.signIn("203.0.113.6", firefox)
	var first, last time.Time
	if err := f.pool.QueryRow(context.Background(), `SELECT first_seen, last_seen FROM sign_in_contexts`).Scan(&first, &last); err != nil {
		t.Fatal(err)
	}
	if time.Since(last) > time.Minute || time.Since(first) < 9*24*time.Hour {
		t.Errorf("first %v ago, last %v ago", time.Since(first), time.Since(last))
	}
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, s := range list {
		out = append(out, s.(string))
	}
	return out
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
