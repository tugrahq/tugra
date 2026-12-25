// Package suspicious notices a sign-in from a context that the user has not
// used before, and tells the user. A context is the network of the client
// address (the /24 of an IPv4 address, the /48 of an IPv6 one) together with
// the family of the browser. It is kept small and explainable: no scoring, no
// geographic database, no call to another service.
//
// The place that decides is SignedIn. Every session type calls it where a
// sign-in has succeeded, after the second factor: the sessions of the direct
// API (password, second factor, passkey, native social sign-in), the single
// sign-on session of the browser (password, social, custom login page,
// passkey) and the session of the admin panel. Methods do not have their own
// copies.
package suspicious

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
)

const (
	// Retention is how long a context is remembered after its last use.
	Retention = 90 * 24 * time.Hour
	// MaxContexts is how many contexts are kept for a user. The oldest go first.
	MaxContexts = 20

	// WrongCodes wrong second-factor codes within WrongCodesWindow, just before a
	// sign-in that worked, are a signal of their own.
	WrongCodes       = 3
	wrongCodesWindow = 15 * time.Minute
	// A sign-in within resetWindow of a password reset, from a new context.
	resetWindow = time.Hour
)

// The signals that the audit event names.
const (
	// NewContext: a network and browser that this user has not signed in from,
	// while the account has a history.
	NewContext = "new_context"
	// WrongCodesSignal: several wrong second-factor codes just before.
	WrongCodesSignal = "wrong_codes"
	// AfterReset: the first sign-in from a new context right after a password
	// reset.
	AfterReset = "after_password_reset"
)

// Action is the audit action of an unusual sign-in.
const Action = "signin.unusual"

// Notifier tells the user. The notice goes by email, without a link, and only
// if the tenant sends security notices.
type Notifier interface {
	UnusualSignIn(ctx context.Context, tenant string, user pgtype.UUID, network, browser string)
}

// Options are what a Detector needs.
type Options struct {
	Pool   *pgxpool.Pool
	Audit  *audit.Recorder
	Notice Notifier
	Logger *slog.Logger
	// Observe counts an unusual sign-in by the action that the tenant set
	// (notify or step_up).
	Observe func(action string)
}

// Detector finds unusual sign-ins. Its methods never fail the sign-in they are
// about, and do nothing on a nil Detector.
type Detector struct{ o Options }

// New returns a Detector.
func New(o Options) *Detector { return &Detector{o: o} }

// SignedIn is called after a user has signed in completely, second factor
// included, with the client in ctx (see WithClient). With the setting off it
// does nothing at all, and nothing is stored. Otherwise it remembers the
// context, and for an unusual sign-in writes the audit event signin.unusual and
// queues the notice.
//
// A sign-in is unusual if the user has signed in before, in the last 90 days,
// and not from this context; if there were wrong second-factor codes just
// before; or if it follows a password reset from a new context. The first
// sign-in of an account, and one without an address and a User-Agent to go by,
// is never unusual.
func (d *Detector) SignedIn(ctx context.Context, tenant string, user pgtype.UUID, amr []string) {
	if d == nil || !user.Valid {
		return
	}
	mode, err := directory.GetSuspiciousSignIn(ctx, d.o.Pool, tenant)
	if err != nil {
		d.fail("cannot read the setting of suspicious sign-ins", tenant, err)
		return
	}
	if mode == directory.SuspiciousOff {
		return
	}
	key, ok := contextOf(ctx)
	if !ok {
		return
	}
	var isNew bool
	var history int32
	err = pgx.BeginFunc(ctx, d.o.Pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		trim := dbgen.TrimSignInContextsParams{TenantID: tenant, UserID: user, KeepSeconds: Retention.Seconds(), MaxRows: MaxContexts}
		// First what is past its time, so that a context that ran out counts as unseen.
		if err := q.TrimSignInContexts(ctx, trim); err != nil {
			return err
		}
		h, err := q.SignInContextHistory(ctx, dbgen.SignInContextHistoryParams{
			TenantID: tenant, UserID: user, Network: key.network, Agent: key.agent, KeepSeconds: Retention.Seconds()})
		if err != nil {
			return err
		}
		history = h.Total
		isNew, err = q.RememberSignInContext(ctx, dbgen.RememberSignInContextParams{TenantID: tenant, UserID: user, Network: key.network, Agent: key.agent})
		if err != nil {
			return err
		}
		return q.TrimSignInContexts(ctx, trim)
	})
	if err != nil {
		d.fail("cannot remember the sign-in context", tenant, err)
		return
	}
	var signals []string
	fresh := isNew && history > 0
	if fresh {
		signals = append(signals, NewContext)
	}
	subject := directory.UUIDString(user)
	if n := d.recent(ctx, tenant, subject, "user.mfa_verify", audit.Failure, wrongCodesWindow); n >= WrongCodes {
		signals = append(signals, WrongCodesSignal)
	}
	if fresh && d.recent(ctx, tenant, subject, "user.password_reset", audit.Success, resetWindow) > 0 {
		signals = append(signals, AfterReset)
	}
	if len(signals) == 0 {
		return
	}
	if d.o.Observe != nil {
		d.o.Observe(string(mode))
	}
	d.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: Action, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
		Target:  audit.Target{Type: "user", ID: subject},
		Details: map[string]any{"signals": signals, "action": string(mode), "amr": slices.Clone(amr)},
	})
	if d.o.Notice != nil {
		d.o.Notice.UnusualSignIn(ctx, tenant, user, key.network, key.browser)
	}
}

// StepUp says whether the second factor has to be given at a place where it
// would be skipped, because the client of ctx is a context that the user has
// not used before. It is true only under the setting step_up, for a user who has
// a history. It changes nothing in the database.
func (d *Detector) StepUp(ctx context.Context, tenant string, user pgtype.UUID) (bool, error) {
	if d == nil {
		return false, nil
	}
	mode, err := directory.GetSuspiciousSignIn(ctx, d.o.Pool, tenant)
	if err != nil || mode != directory.SuspiciousStepUp {
		return false, err
	}
	key, ok := contextOf(ctx)
	if !ok {
		return false, nil
	}
	h, err := dbgen.New(d.o.Pool).SignInContextHistory(ctx, dbgen.SignInContextHistoryParams{
		TenantID: tenant, UserID: user, Network: key.network, Agent: key.agent, KeepSeconds: Retention.Seconds()})
	return err == nil && h.Total > 0 && h.Known == 0, err
}

// Purge deletes the contexts that ran out, and those of deleted users.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeSignInContexts(ctx, Retention.Seconds())
	return err
}

type contextKey struct {
	network, browser string
	agent            []byte
}

// contextOf is the context of the client in ctx. It is false if nothing is
// known, because there is nothing to compare then.
func contextOf(ctx context.Context) (contextKey, bool) {
	c := ClientFrom(ctx)
	key := contextKey{network: Network(c.IP), browser: Browser(c.UserAgent)}
	if key.network == "" && key.browser == "" {
		return contextKey{}, false
	}
	key.agent = agentHash(key.browser)
	return key, true
}

func (d *Detector) recent(ctx context.Context, tenant, user, action, outcome string, window time.Duration) int {
	n, err := dbgen.New(d.o.Pool).CountRecentUserEvents(ctx, dbgen.CountRecentUserEventsParams{
		TenantID: tenant, ActorID: user, Action: action, Outcome: outcome, WindowSeconds: window.Seconds()})
	if err != nil {
		d.fail("cannot read the earlier events of a sign-in", tenant, err)
		return 0
	}
	return int(n)
}

func (d *Detector) fail(msg, tenant string, err error) {
	if d.o.Logger != nil {
		d.o.Logger.Error(msg, "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
}
