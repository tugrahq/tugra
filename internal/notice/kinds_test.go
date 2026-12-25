package notice

import (
	"bytes"
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/mail"
	"strings"
	"testing"
)

// The queue query that drops the mails of a changed address keeps the rows
// whose kind begins with notice_.
func TestNoticeKindsKeepThePrefix(t *testing.T) {
	kinds := []string{emailChanged.kind, unusualSignIn("", "").kind}
	for _, w := range byAction {
		kinds = append(kinds, w.kind)
	}
	for _, k := range kinds {
		if !strings.HasPrefix(k, "notice_") {
			t.Errorf("kind %q does not begin with notice_", k)
		}
	}
}

type countQueue struct{ n int }

func (q *countQueue) Enqueue(context.Context, mail.Email) error { q.n++; return nil }

func TestNoticesOfAUserAreCapped(t *testing.T) {
	ctx := context.Background()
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
	var logs bytes.Buffer
	q := &countQueue{}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	n := New(Options{Pool: pool, Queue: q, Logger: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return now }})
	ada, bob := pgtype.UUID{Valid: true, Bytes: [16]byte{1}}, pgtype.UUID{Valid: true, Bytes: [16]byte{2}}
	for range 60 {
		n.EmailChanged(ctx, "acme", ada, "old@example.net")
	}
	if q.n != burst {
		t.Errorf("60 changes queued %d notices, want %d", q.n, burst)
	}
	if got := strings.Count(logs.String(), "are limited"); got != 1 {
		t.Errorf("the drop was logged %d times, want once", got)
	}
	n.EmailChanged(ctx, "acme", bob, "old@example.net")
	if q.n != burst+1 {
		t.Errorf("another user was held back: %d", q.n)
	}
	now = now.Add(window)
	n.EmailChanged(ctx, "acme", ada, "old@example.net")
	if q.n != burst+2 {
		t.Errorf("no notice after the window: %d", q.n)
	}
}
