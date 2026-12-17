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
		Details: map[string]any{"role": "admin", "password": "p1", "Client_Secret": "p2", "refresh_token": "p3", "password_hash": "p4", "api_key": "p5"},
	}
	recorder.Record(ctx, event)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	recorder.Record(cancelled, event) // a request that went away still leaves its record

	events, err := audit.List(ctx, pool, "acme", 0, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("%v %v", events, err)
	}
	if len(events[0].Details) != 1 || events[0].Details["role"] != "admin" || events[0].ID <= events[1].ID {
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
