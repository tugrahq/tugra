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
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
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
	kind          string
	subject, text i18n.Msg
}

// notice is the notice of a kind, whose texts are notice.<name>.subject and
// notice.<name>.text in the catalogs.
func notice(name string) what {
	return what{"notice_" + name, i18n.M("notice." + name + ".subject"), i18n.M("notice." + name + ".text")}
}

// genericBrowsers are the words of suspicious.Browser that are not names.
var genericBrowsers = map[string]string{
	"an unknown browser": "browser.unknown_browser", "an unknown system": "browser.unknown_system",
	"a Python script": "browser.python", "a Go program": "browser.go",
}

// describe puts a browser such as "Firefox on Linux" into the language of the
// message.
func describe(browser string) i18n.Msg {
	word := func(w string) any {
		if key, ok := genericBrowsers[w]; ok {
			return i18n.M(key)
		}
		return w
	}
	if family, system, ok := strings.Cut(browser, " on "); ok {
		return i18n.M("browser.on", "browser", word(family), "system", word(system))
	}
	return i18n.M("browser.name", "browser", word(browser))
}

var byAction = map[string]what{
	"user.password_change":         notice("password_changed"),
	"user.password_reset":          notice("password_reset"),
	"user.password_set":            notice("password_set"),
	"user.mfa_enroll":              notice("mfa_added"),
	"user.mfa_remove":              notice("mfa_removed"),
	"user.mfa_reset":               notice("mfa_reset"),
	"user.mfa_wrong_codes":         notice("mfa_wrong_codes"),
	"user.mfa_recovery_use":        notice("mfa_recovery_used"),
	"user.mfa_recovery_regenerate": notice("mfa_recovery_regenerated"),
	"user.mfa_recovery_reset":      notice("mfa_recovery_reset"),
	"identity.link":                notice("identity_linked"),
	"identity.unlink":              notice("identity_unlinked"),
	"identity.revoke":              notice("identity_revoked"),
	"passkey.register":             notice("passkey_added"),
	"passkey.remove":               notice("passkey_removed"),
	"session.end":                  notice("sessions_ended"),
}

var emailChanged = notice("email_changed")

// settingsChanged goes to the administrators of the tenant, not to one user.
var settingsChanged = notice("settings_changed")

// adminActions change where passwords and reset links go or who answers for a
// sign-in.
var adminActions = map[string]bool{"smtp.update": true, "ldap.update": true, "idp.update": true}

// Observe is the Notify of the audit recorder. It queues a notice for an event
// that changed an account, and ignores every other event.
func (n *Notifier) Observe(ctx context.Context, e audit.Event) {
	if n == nil || e.Outcome != audit.Success {
		return
	}
	if adminActions[e.Action] {
		n.tellAdministrators(ctx, e.Tenant)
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

// tellAdministrators queues the notice of a changed setting to every
// administrator of the tenant.
func (n *Notifier) tellAdministrators(ctx context.Context, tenant string) {
	list, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	users, err := directory.TenantAdministrators(list, n.o.Pool, tenant)
	if err != nil {
		n.o.Logger.Warn("cannot list the administrators for a security notice", "tenant", logsafe.Clean(tenant), "error", err.Error())
		return
	}
	for _, user := range users {
		n.send(ctx, tenant, user, settingsChanged, "")
	}
}

// unusualSignIn is the notice of a sign-in from a context that the user has not
// used before. It names the browser family and the network, never the address.
func unusualSignIn(network, browser string) what {
	var browserPart, networkPart i18n.Msg
	if browser != "" {
		browserPart = i18n.M("notice.unusual_sign_in.browser", "browser", describe(browser))
	}
	if network != "" {
		networkPart = i18n.M("notice.unusual_sign_in.network", "network", network)
	}
	w := notice("unusual_sign_in")
	w.text = append(w.text, "browser", browserPart, "network", networkPart)
	return w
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
	// The notices to administrators are counted apart, so that they cannot use
	// up those about the account of the administrator.
	bucket, advice := tenant, i18n.M("notice.not_you")
	if w.kind == settingsChanged.kind {
		bucket, advice = tenant+"/administrators", i18n.M("notice.settings_changed.check")
	}
	if ok, first := n.allow(bucket, user); !ok {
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
			Paragraphs: []i18n.Msg{
				w.text,
				i18n.M("notice.when", "time", n.o.Now().UTC().Format("2006-01-02 15:04")),
				advice,
			},
			Footnote: i18n.M("notice.footnote"),
		},
	})
	// Without SMTP settings, or for a user who cannot get email, there is
	// nothing to send, and that is no error.
	if err != nil && !errors.Is(err, mail.ErrNotConfigured) && !errors.Is(err, mail.ErrNoRecipient) {
		fail("cannot queue a security notice", err)
	}
}
