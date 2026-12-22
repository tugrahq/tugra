// Package notice tells a user by email when something important about their
// account changes, so that a stolen password or a rogue administrator cannot
// act unseen. A notice says what happened and when, and what to do if it was
// not the user. It never has a link, because a link in such a message is what
// an attacker would copy. Audit events are not changed: the notifier listens to
// them.
package notice

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
)

// Queue is the mail queue. A message that it cannot take is lost, so that the
// change it is about is never held up.
type Queue interface {
	Enqueue(ctx context.Context, e mail.Email) error
}

// Options are what a Notifier needs.
type Options struct {
	Pool   *pgxpool.Pool
	Queue  Queue
	Logger *slog.Logger
	// Now is the clock, time.Now if nil.
	Now func() time.Time
}

// Notifier queues the notices. Its methods never fail and are safe to call on a
// nil Notifier, which does nothing.
type Notifier struct{ o Options }

// New returns a Notifier.
func New(o Options) *Notifier {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Notifier{o: o}
}

// timeout bounds the work of one notice. The change it is about is done, and
// the request waits for this.
const timeout = 10 * time.Second

// what a notice says, by the audit action it follows.
type what struct {
	kind, subject, text string
}

var byAction = map[string]what{
	"user.password_change": {"notice_password_changed", "Your password was changed", "Your password was changed."},
	"user.password_reset":  {"notice_password_reset", "Your password was reset", "Your password was reset with the link that was sent to this address."},
	"user.password_set":    {"notice_password_set", "A new password was set for your account", "An administrator set a new password for your account."},
	"user.mfa_enroll":      {"notice_mfa_added", "A second factor was added to your account", "A second factor was added to your account."},
	"user.mfa_remove":      {"notice_mfa_removed", "A second factor was removed from your account", "A second factor was removed from your account."},
	"user.mfa_reset":       {"notice_mfa_reset", "Your second factor was reset", "Your second factor was reset by an administrator. You can set up a new one when you sign in."},
	"session.end":          {"notice_sessions_ended", "Your sessions were ended", "All your sessions were ended by someone else. You have to sign in again everywhere."},
}

var emailChanged = what{"notice_email_changed", "The email address of your account was changed", "The email address of your account was changed. This message goes to the old address."}

// Observe is the Notify of the audit recorder. It queues a notice for an event
// that changed an account, and ignores every other event.
func (n *Notifier) Observe(ctx context.Context, e audit.Event) {
	if n == nil || e.Outcome != audit.Success {
		return
	}
	w, ok := byAction[e.Action]
	if !ok {
		return
	}
	subject := e.Actor.ID
	if e.Target.Type == "user" {
		subject = e.Target.ID
	} else if e.Actor.Type != audit.User {
		return
	}
	if e.Action == "session.end" && (e.Target.Type != "user" || e.Actor.ID == e.Target.ID) {
		// One session, or the user who ends their own sessions.
		return
	}
	var user pgtype.UUID
	if user.Scan(subject) != nil {
		return
	}
	n.send(ctx, e.Tenant, user, w, "")
}

// EmailChanged queues the notice of a new email address to the old one. The
// user is told at the address that they left, because the new one may be the
// attacker's.
func (n *Notifier) EmailChanged(ctx context.Context, tenant string, user pgtype.UUID, old string) {
	if n == nil || !mail.ValidAddress(old) {
		return
	}
	n.send(ctx, tenant, user, emailChanged, old)
}

func (n *Notifier) send(ctx context.Context, tenant string, user pgtype.UUID, w what, address string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	fail := func(msg string, err error) {
		// The error names a step, never the address or the content.
		n.o.Logger.Warn(msg, "tenant", logsafe.Clean(tenant), "kind", w.kind, "error", err.Error())
	}
	on, err := directory.SecurityNoticesOn(ctx, n.o.Pool, tenant)
	if err != nil {
		if !errors.Is(err, directory.ErrNotFound) {
			fail("cannot read the setting of the security notices", err)
		}
		return
	}
	if !on {
		return
	}
	err = n.o.Queue.Enqueue(ctx, mail.Email{
		Tenant: tenant, User: user, Kind: w.kind, TTL: mail.MaxTTL, Address: address,
		Content: mail.Content{
			Subject: w.subject,
			Paragraphs: []string{
				w.text,
				"When: " + n.o.Now().UTC().Format("2006-01-02 15:04") + " UTC.",
				"If this was not you, change your password if you can still sign in, and contact an administrator.",
			},
			Footnote: "This message is a notice. It has no link, and you do not need to answer it.",
		},
	})
	// Without SMTP settings, or for a user who cannot get email, there is
	// nothing to send, and that is no error.
	if err != nil && !errors.Is(err, mail.ErrNotConfigured) && !errors.Is(err, mail.ErrNoRecipient) {
		fail("cannot queue a security notice", err)
	}
}
