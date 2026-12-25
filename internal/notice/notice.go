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
	"sync"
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
type Notifier struct {
	o Options

	mu   sync.Mutex
	sent map[string]history // by tenant and user
}

type history struct {
	times  []time.Time // when the last notices were queued
	warned bool        // a drop in this window was logged
}

// A user gets at most burst notices in each window, from one replica. More are
// dropped and logged once per window, so that a run of changes cannot fill an
// inbox or the reputation of the SMTP server. The first notice of a window
// already tells the user that something is going on.
const (
	burst  = 5
	window = 10 * time.Minute
)

// New returns a Notifier.
func New(o Options) *Notifier {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Notifier{o: o, sent: map[string]history{}}
}

// allow says whether the user may get another notice now, and counts it. drop
// is true for the first notice that is dropped in a window, which is logged.
func (n *Notifier) allow(tenant string, user pgtype.UUID) (ok, firstDrop bool) {
	now := n.o.Now()
	key := tenant + "/" + directory.UUIDString(user)
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.sent) > 4096 {
		for k, h := range n.sent {
			if len(h.times) == 0 || now.Sub(h.times[len(h.times)-1]) >= window {
				delete(n.sent, k)
			}
		}
	}
	h := n.sent[key]
	recent := h.times[:0:0]
	for _, t := range h.times {
		if now.Sub(t) < window {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		h.warned = false
	}
	h.times = recent
	if len(recent) >= burst {
		firstDrop = !h.warned
		h.warned = true
		n.sent[key] = h
		return false, firstDrop
	}
	h.times = append(recent, now)
	n.sent[key] = h
	return true, false
}

// timeout bounds the work of one notice. The change it is about is done, and
// the request waits for this.
const timeout = 10 * time.Second

// what a notice says, by the audit action it follows.
type what struct {
	kind, subject, text string
}

var byAction = map[string]what{
	"user.password_change":         {"notice_password_changed", "Your password was changed", "Your password was changed."},
	"user.password_reset":          {"notice_password_reset", "Your password was reset", "Your password was reset with the link that was sent to this address."},
	"user.password_set":            {"notice_password_set", "A new password was set for your account", "An administrator set a new password for your account."},
	"user.mfa_enroll":              {"notice_mfa_added", "A second factor was added to your account", "A second factor was added to your account."},
	"user.mfa_remove":              {"notice_mfa_removed", "A second factor was removed from your account", "A second factor was removed from your account."},
	"user.mfa_reset":               {"notice_mfa_reset", "Your second factor was reset", "Your second factor was reset by an administrator. You can set up a new one when you sign in."},
	"user.mfa_recovery_use":        {"notice_mfa_recovery_used", "A recovery code of your account was used", "A recovery code was used as the second factor of your account. It cannot be used again."},
	"user.mfa_recovery_regenerate": {"notice_mfa_recovery_regenerated", "New recovery codes were made for your account", "New recovery codes were made for your account. The old ones no longer work."},
	"user.mfa_recovery_reset":      {"notice_mfa_recovery_reset", "Your recovery codes were reset", "An administrator reset your recovery codes. They no longer work, and you can make new ones on your account page."},
	"identity.link":                {"notice_identity_linked", "An account was linked to your account", "An account at an identity provider (Google or Apple) was linked to your account. It can be used to sign in."},
	"identity.unlink":              {"notice_identity_unlinked", "An account was unlinked from your account", "An account at an identity provider (Google or Apple) was unlinked from your account. It can no longer be used to sign in."},
	"identity.revoke":              {"notice_identity_revoked", "An account was unlinked from your account", "Apple told us that you stopped using Apple ID with this site or deleted your Apple account. The Apple account was unlinked from your account here and can no longer be used to sign in, and the sessions that it signed in were ended."},
	"passkey.register":             {"notice_passkey_added", "A passkey was added to your account", "A passkey was added to your account."},
	"passkey.remove":               {"notice_passkey_removed", "A passkey was removed from your account", "A passkey was removed from your account."},
	"session.end":                  {"notice_sessions_ended", "Your sessions were ended", "All your sessions were ended by someone else. You have to sign in again everywhere."},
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
	if (e.Action == "identity.link" || e.Action == "identity.unlink" || e.Action == "passkey.remove") && e.Details["self"] != true {
		// Only what the user did themselves. A sign-in that links is not a change
		// to tell the user about, and the management API has its own audit.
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

// unusualSignIn is the notice of a sign-in from a context that the user has not
// used before. It names the browser family and the network, never the address.
func unusualSignIn(network, browser string) what {
	text := "Your account was used to sign in from a network or browser that it has not been used from before."
	if browser != "" {
		text += " Browser: " + browser + "."
	}
	if network != "" {
		text += " Network: " + network + " (approximate)."
	}
	return what{"notice_unusual_sign_in", "New sign-in to your account", text + " You can see and end your sessions on your account page."}
}

// UnusualSignIn queues the notice of an unusual sign-in. network is the range
// of the client address as the detector keeps it, and browser a family such as
// "Firefox on Linux"; both may be empty. It is the Notice of suspicious.Options.
func (n *Notifier) UnusualSignIn(ctx context.Context, tenant string, user pgtype.UUID, network, browser string) {
	if n == nil {
		return
	}
	n.send(ctx, tenant, user, unusualSignIn(network, browser), "")
}

func (n *Notifier) send(ctx context.Context, tenant string, user pgtype.UUID, w what, address string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	fail := func(msg string, err error) {
		// The error names a step, never the address or the content.
		n.o.Logger.Warn(msg, "tenant", logsafe.Clean(tenant), "kind", w.kind, "error", err.Error())
	}
	if ok, first := n.allow(tenant, user); !ok {
		if first {
			fail("security notices of a user are limited, more are dropped", errors.New("rate limit"))
		}
		return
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
