// Package noticetest lets a test of a flow see the security notices that the
// flow makes: a real notifier and queue, and an SMTP server in the test.
package noticetest

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/notice"
)

// Inbox is the SMTP server that the notices go to.
type Inbox struct {
	queue    *mail.Queue
	store    *mail.Store
	server   *mailtest.Server
	notifier *notice.Notifier
}

// Notifier is the notifier that the recorder uses, for a flow that tells it
// about more than audit events.
func (i *Inbox) Notifier() *notice.Notifier { return i.notifier }

// Queue is the queue that sends the notices. Other flows of a test may use it,
// and the server of the Inbox gets what they send.
func (i *Inbox) Queue() *mail.Queue { return i.queue }

// Server is the SMTP server of the test.
func (i *Inbox) Server() *mailtest.Server { return i.server }

// Store holds the SMTP settings, which are those of the system realm.
func (i *Inbox) Store() *mail.Store { return i.store }

// Attach makes recorder queue the notices of its events, and the system realm
// send them to a server of the test. It replaces the SMTP settings of the system
// realm. Call it before the recorder is used.
func Attach(t testing.TB, pool *pgxpool.Pool, recorder *audit.Recorder) *Inbox {
	t.Helper()
	box, err := encrypt.New([]byte(strings.Repeat("n", 32)))
	if err != nil {
		t.Fatal(err)
	}
	server := mailtest.Start(t, mailtest.Options{Password: "inbox-password"})
	store := mail.NewStore(pool, box)
	settings := mail.Settings{Host: mailtest.Host, Port: server.Port, Username: "mailer", Password: "inbox-password", From: "no-reply@example.com"}
	if err := store.Put(context.Background(), directory.SystemTenant, settings, true); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	queue := mail.NewQueue(mail.QueueOptions{
		Pool: pool, Store: store, Box: box, PublicURL: "https://id.example.com", Logger: logger,
		Sender: mail.Sender{RootCAs: server.Roots, Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}},
	})
	notifier := notice.New(notice.Options{Pool: pool, Queue: queue, Logger: logger})
	recorder.Notify = notifier.Observe
	return &Inbox{queue: queue, store: store, server: server, notifier: notifier}
}

// Messages delivers what is queued and returns every message so far.
func (i *Inbox) Messages(t testing.TB) []mailtest.Message {
	t.Helper()
	if err := i.queue.DeliverDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	return i.server.Messages()
}
