package audit_test

import (
	"fmt"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

func newAnonymous(t *testing.T) (*audit.Recorder, func(tenant string) []audit.Stored, func(query string)) {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, tenant, tenant); err != nil {
			t.Fatal(err)
		}
	}
	recorder := audit.NewRecorder(pool, slog.New(slog.DiscardHandler))
	recorder.Limiter = ratelimit.New(pool, []byte("0123456789abcdef0123456789abcdef"))
	list := func(tenant string) []audit.Stored {
		events, err := audit.List(ctx, pool, tenant, 0, 1000)
		if err != nil {
			t.Fatal(err)
		}
		return events
	}
	exec := func(query string) {
		if _, err := pool.Exec(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	return recorder, list, exec
}

func failure(tenant string) audit.Event {
	return audit.Event{
		Tenant: tenant, Action: "panel.sign_in", Outcome: audit.Failure,
		Actor: audit.Actor{Type: audit.Anonymous, Realm: tenant}, Target: audit.Target{Type: "tenant", ID: tenant},
		Details: map[string]any{"reason": "invalid_credentials"},
	}
}

func TestAnonymousFailuresOfOneAddressAreCapped(t *testing.T) {
	recorder, list, exec := newAnonymous(t)
	ip := netip.MustParseAddr("192.0.2.7")
	for i := 0; i < 500; i++ {
		recorder.RecordAnonymousFailure(ctx, ip, failure("acme"))
	}
	events := list("acme")
	// The budget of the address, and one event that says that more came.
	if want := ratelimit.AnonymousFailure.Source.Max + 1; len(events) != want {
		t.Fatalf("%d events, want %d", len(events), want)
	}
	last := events[0]
	if last.Details["reason"] != "failures_not_recorded" || last.Details["scope"] != "address" {
		t.Errorf("the summary: %+v", last.Details)
	}
	for _, e := range events[1:] {
		if e.Details["reason"] != "invalid_credentials" {
			t.Errorf("an event before the cap: %+v", e.Details)
		}
	}
	// The summary is not repeated while the lockout lasts, and the next window
	// starts with the first failures again.
	exec("UPDATE rate_limits SET locked_until = now() - interval '1 second', window_start = now() - interval '6 minutes'")
	recorder.RecordAnonymousFailure(ctx, ip, failure("acme"))
	if got := len(list("acme")); got != len(events)+1 {
		t.Errorf("after the window: %d events, want %d", got, len(events)+1)
	}
}

func TestAnonymousFailuresOfOneRealmAreCappedAcrossAddresses(t *testing.T) {
	recorder, list, _ := newAnonymous(t)
	for i := 0; i < 400; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.%d.%d", i/200, i%200+1))
		recorder.RecordAnonymousFailure(ctx, ip, failure("acme"))
	}
	events := list("acme")
	if max := ratelimit.AnonymousFailure.Tenant.Max + 1; len(events) != max {
		t.Fatalf("%d events, want %d", len(events), max)
	}
	if events[0].Details["scope"] != "realm" {
		t.Errorf("the summary: %+v", events[0].Details)
	}
	// Another realm has its own budget.
	recorder.RecordAnonymousFailure(ctx, netip.MustParseAddr("198.51.100.250"), failure("globex"))
	if got := len(list("globex")); got != 1 {
		t.Errorf("globex has %d events", got)
	}
}

func TestSummariesOfARealmAreBounded(t *testing.T) {
	recorder, list, _ := newAnonymous(t)
	// Many addresses that each go over their own budget.
	for a := 0; a < 40; a++ {
		ip := netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", a+1))
		for i := 0; i < 15; i++ {
			recorder.RecordAnonymousFailure(ctx, ip, failure("acme"))
		}
	}
	limit := ratelimit.AnonymousFailure.Tenant.Max + ratelimit.AnonymousSummary.Tenant.Max + 1
	if got := len(list("acme")); got > limit {
		t.Errorf("%d events, at most %d expected", got, limit)
	}
}

func TestWithoutALimiterEveryFailureIsWritten(t *testing.T) {
	recorder, list, _ := newAnonymous(t)
	recorder.Limiter = nil
	for i := 0; i < 30; i++ {
		recorder.RecordAnonymousFailure(ctx, netip.MustParseAddr("192.0.2.9"), failure("acme"))
	}
	if got := len(list("acme")); got != 30 {
		t.Errorf("%d events", got)
	}
}
