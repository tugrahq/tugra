package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
)

func retentionPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	return pool
}

// record writes n events for the tenant and moves them age into the past.
func record(t *testing.T, pool *pgxpool.Pool, tenant string, n int, age time.Duration) {
	t.Helper()
	r := audit.NewRecorder(pool, slog.New(slog.DiscardHandler))
	for range n {
		r.Record(ctx, audit.Event{Tenant: tenant, Action: "user.update", Outcome: audit.Success,
			Actor: audit.Actor{Type: audit.User, ID: "u1", Realm: tenant}, Target: audit.Target{Type: "user", ID: "marker-" + age.String()}})
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_events SET at = now() - $1::interval WHERE tenant_id = $2 AND target_id = $3`,
		age.String(), tenant, "marker-"+age.String()); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, where string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE "+where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const day = 24 * time.Hour

// purged adds up the counts that a purger logged.
func purged(t *testing.T, logs string) (total int64) {
	t.Helper()
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Msg    string `json:"msg"`
			Count  int64  `json:"count"`
			Cutoff string `json:"cutoff"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Msg != "audit events purged" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, entry.Cutoff); err != nil {
			t.Errorf("cutoff %q", entry.Cutoff)
		}
		total += entry.Count
	}
	return total
}

func TestPurgeDeletesOldEventsOfEveryTenantAndKeepsNewerOnes(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 3, 100*day)
	record(t, pool, "globex", 2, 100*day)
	record(t, pool, "acme", 4, 10*day)
	record(t, pool, "globex", 1, time.Hour)
	var logs bytes.Buffer
	p := &audit.Purger{Pool: pool, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), Keep: 90 * day}
	if err := p.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "at < now() - interval '90 days'"); n != 0 {
		t.Errorf("%d old events are left", n)
	}
	if n := count(t, pool, "true"); n != 5 {
		t.Errorf("%d events are left, want the 5 newer ones", n)
	}
	if got := purged(t, logs.String()); got != 5 {
		t.Errorf("logged %d, want 5: %s", got, logs.String())
	}
	if strings.Contains(logs.String(), "marker") || strings.Contains(logs.String(), "u1") {
		t.Errorf("the log names events: %s", logs.String())
	}
	// A run that finds nothing is silent.
	logs.Reset()
	if err := p.Purge(ctx); err != nil || logs.Len() != 0 {
		t.Errorf("%v %q", err, logs.String())
	}
}

func TestPurgeDeletesNothingWithoutRetention(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 3, 5000*day)
	var logs bytes.Buffer
	for _, keep := range []time.Duration{0, -day} {
		p := &audit.Purger{Pool: pool, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), Keep: keep}
		if err := p.Purge(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, pool, "true"); n != 3 || logs.Len() != 0 {
		t.Errorf("%d events, log %q", n, logs.String())
	}
}

func TestPurgeWorksInBatchesAndCapsARun(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 25, 100*day)
	record(t, pool, "acme", 2, time.Hour)
	var logs bytes.Buffer
	p := &audit.Purger{Pool: pool, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), Keep: 90 * day, Batch: 10, MaxBatches: 2}
	if err := p.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "true"); n != 7 {
		t.Fatalf("a run of two batches of 10 left %d events, want 7", n)
	}
	if !strings.Contains(logs.String(), `"more":true`) {
		t.Errorf("the log does not say that more is left: %s", logs.String())
	}
	logs.Reset()
	if err := p.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "true"); n != 2 || purged(t, logs.String()) != 5 || !strings.Contains(logs.String(), `"more":false`) {
		t.Errorf("%d events, log %s", n, logs.String())
	}
}

func TestPurgeOnSeveralReplicasDeletesEachEventOnce(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 200, 100*day)
	record(t, pool, "globex", 100, 100*day)
	record(t, pool, "acme", 5, time.Hour)
	const replicas = 4
	logs := make([]bytes.Buffer, replicas)
	var wg sync.WaitGroup
	for i := range replicas {
		wg.Go(func() {
			p := &audit.Purger{Pool: pool, Logger: slog.New(slog.NewJSONHandler(&logs[i], nil)), Keep: 90 * day, Batch: 7}
			if err := p.Purge(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	var total int64
	for i := range logs {
		total += purged(t, logs[i].String())
	}
	// The replicas skip each other's rows, so a replica may stop with some left
	// that another one had locked. Another run takes them.
	if left := count(t, pool, "at < now() - interval '90 days'"); left != 0 {
		p := &audit.Purger{Pool: pool, Logger: slog.New(slog.DiscardHandler), Keep: 90 * day, Batch: 7}
		if err := p.Purge(ctx); err != nil {
			t.Fatal(err)
		}
		total += int64(left)
	}
	if n := count(t, pool, "true"); n != 5 || total != 300 {
		t.Errorf("%d events left, %d deletions counted", n, total)
	}
}

func TestPurgeDoesNotWaitForLockedRowsOrBlockNewEvents(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 3, 100*day)
	// Another replica holds one old row in the middle of its batch.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT id FROM audit_events WHERE tenant_id = 'acme' ORDER BY id LIMIT 1 FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		p := &audit.Purger{Pool: pool, Logger: slog.New(slog.DiscardHandler), Keep: 90 * day}
		done <- p.Purge(ctx)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the purge waits for a locked row")
	}
	if n := count(t, pool, "true"); n != 1 {
		t.Errorf("%d events left, want only the locked one", n)
	}
	// Writing is not blocked either.
	record(t, pool, "acme", 1, 0)
	if n := count(t, pool, "true"); n != 2 {
		t.Errorf("%d events", n)
	}
}

func TestPurgeStopsWithTheContextAndLogsWhatWentBefore(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 30, 100*day)
	var logs bytes.Buffer
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	p := &audit.Purger{Pool: pool, Logger: slog.New(slog.NewJSONHandler(&logs, nil)), Keep: 90 * day, Batch: 5}
	if err := p.Purge(cctx); err == nil {
		t.Error("a cancelled context is not an error")
	}
	if n := count(t, pool, "true"); n != 30 || logs.Len() != 0 {
		t.Errorf("%d events, log %q", n, logs.String())
	}
}

func TestPurgeUsesTheClock(t *testing.T) {
	pool := retentionPool(t)
	record(t, pool, "acme", 2, 10*day)
	p := &audit.Purger{Pool: pool, Logger: slog.New(slog.DiscardHandler), Keep: 90 * day,
		Now: func() time.Time { return time.Now().Add(100 * day) }}
	if err := p.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "true"); n != 0 {
		t.Errorf("%d events", n)
	}
}
