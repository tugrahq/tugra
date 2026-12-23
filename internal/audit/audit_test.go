package audit_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
)

var ctx = context.Background()

func TestRecordKeepsOrdinaryDetailsAndDropsSecrets(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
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
	recorder := audit.NewRecorder(pool, logger)
	event := audit.Event{
		Tenant: "acme", Action: "user.update", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.User, ID: "u1", Realm: "acme"}, Target: audit.Target{Type: "user", ID: "u2"},
		Details: map[string]any{"role": "admin", "password": "p1", "Client_Secret": "p2", "refresh_token": "p3", "password_hash": "p4", "api_key": "p5", "password_cleared": true},
	}
	recorder.Record(ctx, event)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	recorder.Record(cancelled, event) // a request that went away still leaves its record

	events, err := audit.List(ctx, pool, "acme", 0, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("%v %v", events, err)
	}
	// password_cleared says that a password was removed and is a plain fact.
	if len(events[0].Details) != 2 || events[0].Details["role"] != "admin" || events[0].Details["password_cleared"] != true || events[0].ID <= events[1].ID {
		t.Errorf("%+v", events)
	}
	if older, err := audit.List(ctx, pool, "acme", events[0].ID, 10); err != nil || len(older) != 1 {
		t.Errorf("page %v %v", older, err)
	}
	if logs.Len() != 0 && strings.Contains(logs.String(), "p1") {
		t.Errorf("log %s", logs.String())
	}

	// An event that cannot be stored is logged without its details, and nothing panics.
	logs.Reset()
	bad := event
	bad.Tenant = "nobody"
	bad.Details = map[string]any{"big": strings.Repeat("x", 5000), "note": "secret-free"}
	recorder.Record(ctx, bad)
	bad = event
	bad.Tenant = "nobody"
	bad.Details = map[string]any{"role": "visible-in-no-log"}
	recorder.Record(ctx, bad)
	if got := logs.String(); strings.Count(got, "cannot record an audit event") != 2 || strings.Contains(got, "xxxx") || strings.Contains(got, "visible-in-no-log") {
		t.Errorf("log %s", got)
	}
	if after, _ := audit.List(ctx, pool, "acme", 0, 10); len(after) != 2 {
		t.Errorf("%d events", len(after))
	}
}

// Details that cannot be stored do not take the event with them: what a caller
// sends must not decide whether it is recorded.
func TestRecordStoresTheEventWhateverTheDetailsAre(t *testing.T) {
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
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
	recorder := audit.NewRecorder(pool, slog.New(slog.DiscardHandler))
	for name, c := range map[string]struct {
		target  string
		details map[string]any
	}{
		"too large":            {"r", map[string]any{"role": "admin", "permissions": []string{strings.Repeat("x", 5000)}}},
		"a NUL in the details": {"r", map[string]any{"role": "admin", "permissions": []string{"a\x00b"}}},
		"a NUL in the target":  {"r\x00\xff", map[string]any{"role": "admin"}},
	} {
		recorder.Record(ctx, audit.Event{
			Tenant: "acme", Action: "role.create", Outcome: audit.Denied,
			Actor: audit.Actor{Type: audit.User, ID: "u1", Realm: "acme"}, Target: audit.Target{Type: "role", ID: c.target},
			Details: c.details,
		})
		events, err := audit.List(ctx, pool, "acme", 0, 1)
		if err != nil || len(events) != 1 || events[0].Outcome != audit.Denied || events[0].Details["role"] != "admin" {
			t.Fatalf("%s: %+v %v", name, events, err)
		}
		if _, err := pool.Exec(ctx, "DELETE FROM audit_events"); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "a NUL in the target") {
			continue
		}
		if events[0].Details["truncated"] != true || events[0].Details["permissions"] != nil {
			t.Errorf("%s: %+v", name, events[0].Details)
		}
	}
}
