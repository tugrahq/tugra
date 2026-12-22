// Package enrolcodetest gives tests the pieces of the enrolment code: the
// store, the service that sends a code by email, and a mail server that keeps
// what it got.
package enrolcodetest

import (
	"context"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net/netip"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/notice/noticetest"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Kit is what a test needs of the enrolment code.
type Kit struct {
	Store   *enrolcode.Store
	Service *enrolcode.Service
	Queue   *mail.Queue
	Mails   *mailtest.Server
	SMTP    *mail.Store
	pool    *pgxpool.Pool
	box     *encrypt.Box
}

// OnInbox returns a Kit that sends through the queue and the server of a
// noticetest.Inbox, which is configured already.
func OnInbox(pool *pgxpool.Pool, box *encrypt.Box, limiter *ratelimit.Limiter, inbox *noticetest.Inbox) *Kit {
	k := &Kit{pool: pool, box: box, Queue: inbox.Queue(), SMTP: inbox.Store()}
	k.Mails = inbox.Server()
	k.Store = enrolcode.NewStore(pool, box.Derive("enrolment-code"))
	k.Service = &enrolcode.Service{Store: k.Store, SMTP: k.SMTP, Queue: k.Queue, Limiter: limiter}
	return k
}

// New returns a Kit on pool. The mail server is not configured for any tenant
// until Configure is called.
func New(t testing.TB, pool *pgxpool.Pool, box *encrypt.Box, limiter *ratelimit.Limiter, logger *slog.Logger) *Kit {
	t.Helper()
	k := &Kit{pool: pool, box: box, Mails: mailtest.Start(t, mailtest.Options{Password: "smtp-password"})}
	k.SMTP = mail.NewStore(pool, box)
	sender := mail.Sender{RootCAs: k.Mails.Roots, Resolve: func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}
	k.Queue = mail.NewQueue(mail.QueueOptions{Pool: pool, Store: k.SMTP, Box: box, Sender: sender, PublicURL: "https://id.example.com", Logger: logger})
	k.Store = enrolcode.NewStore(pool, box.Derive("enrolment-code"))
	k.Service = &enrolcode.Service{Store: k.Store, SMTP: k.SMTP, Queue: k.Queue, Limiter: limiter}
	return k
}

// Configure gives every tenant the mail server of the Kit.
func (k *Kit) Configure(t testing.TB) {
	t.Helper()
	err := k.SMTP.Put(context.Background(), directory.SystemTenant, mail.Settings{
		Host: mailtest.Host, Port: k.Mails.Port, Username: "mailer", Password: "smtp-password", From: "no-reply@example.com",
	}.Normalized(), true)
	if err != nil {
		t.Fatal(err)
	}
}

var codePattern = regexp.MustCompile(`\b(\d{4}) (\d{4})\b`)

// Deliver sends the queued messages and returns the code of the newest message
// that has one, or "" if there is none.
func (k *Kit) Deliver(t testing.TB) string {
	t.Helper()
	if err := k.Queue.DeliverDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	messages := k.Mails.Messages()
	for i := len(messages) - 1; i >= 0; i-- {
		decoded, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(messages[i].Data)))
		if err != nil {
			t.Fatal(err)
		}
		if m := codePattern.FindStringSubmatch(string(decoded)); m != nil {
			return m[1] + m[2]
		}
	}
	return ""
}
