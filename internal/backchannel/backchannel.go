// Package backchannel tells the applications of a user when a session of the
// user ends (OpenID Connect Back-Channel Logout 1.0). A database trigger queues
// one entry for each client session with an ID token that ends, whatever ended
// it, in the transaction of the change. This package sends the entries: it
// signs a new logout token for every attempt, posts it to the address of the
// client through internal/egress, and retries what can work later. Entries are
// sent at least once, and never later than the retry window.
package backchannel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/token"
)

// What happens to a queued logout, for the metrics.
const (
	OutcomeSent    = "sent"
	OutcomeRetried = "retried" // an attempt failed and another is planned
	OutcomeFailed  = "failed"  // given up: a final answer, or the last attempt
	OutcomeExpired = "expired" // the retry window passed before it was sent
	// OutcomeDropped is an entry that was not sent for another reason: the
	// client has no address any more, or the tenant has too many entries.
	OutcomeDropped = "dropped"
)

// The audit events. The target is the session that ended.
const (
	ActionSent   = "session.backchannel_logout_sent"
	ActionFailed = "session.backchannel_logout_failed"
)

const (
	// lease is how long a claimed entry is left alone. It is longer than one
	// attempt takes.
	lease   = time.Minute
	workers = 4
	poll    = 2 * time.Second
	// perHost is how many requests one replica makes to one host at once, so
	// that a slow application does not hold the workers.
	perHost = 2
	// MaxQueued is how many entries one tenant may have. Older ones beyond it are
	// dropped (counted as dropped), so a mass logout cannot fill the database.
	MaxQueued = 10000
	// purgeBatch is how many expired entries one run of Purge deletes.
	purgeBatch = 500
)

// retryDelays are the waits after each failed attempt. There is one attempt
// more than there are delays. They add up to less than the 10 minutes after
// which the database stops claiming an entry.
var retryDelays = []time.Duration{10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}

// Options are what a Queue needs.
type Options struct {
	Pool   *pgxpool.Pool
	Issuer *token.Issuer
	// PublicURL is the base of the issuers, without a trailing slash.
	PublicURL string
	// Client makes the requests. It must come from egress.NewClient, which is
	// the only way to call an address that an administrator typed.
	Client *http.Client
	Audit  *audit.Recorder
	Logger *slog.Logger
	// Observe counts outcomes. It may be nil.
	Observe func(outcome string, n int)
	// RetryDelays replaces the waits, for tests.
	RetryDelays []time.Duration
}

// Queue sends the queued logout tokens. All replicas share the entries.
type Queue struct {
	Options
	delays []time.Duration

	mu      sync.Mutex
	sending map[string]int // requests in flight, by host
}

// New returns a Queue. Entries are sent only while Run runs.
func New(o Options) *Queue {
	if o.Observe == nil {
		o.Observe = func(string, int) {}
	}
	delays := retryDelays
	if o.RetryDelays != nil {
		delays = o.RetryDelays
	}
	return &Queue{Options: o, delays: delays, sending: map[string]int{}}
}

// Run sends queued logouts until ctx ends. Several are sent at once, so that
// one slow application does not hold up the others.
func (q *Queue) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			ticker := time.NewTicker(poll)
			defer ticker.Stop()
			for {
				if err := q.DeliverDue(ctx); err != nil && ctx.Err() == nil {
					q.Logger.Error("back-channel logout queue failed", "error", err.Error())
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		})
	}
	wg.Wait()
}

// DeliverDue sends the entries that are due, one after the other. The error is
// one of the database: an entry that is not sent is not an error.
func (q *Queue) DeliverDue(ctx context.Context) error {
	for ctx.Err() == nil {
		row, err := q.claim(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		err = q.deliver(ctx, row)
		q.release(row.Host)
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// claim takes the next entry for a host that has not reached perHost. It holds
// the lock while it asks, so that two workers cannot both take the last place
// of a host.
func (q *Queue) claim(ctx context.Context) (dbgen.ClaimBackchannelLogoutRow, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	busy := []string{} // not nil: that would be NULL and match nothing
	for host, n := range q.sending {
		if n >= perHost {
			busy = append(busy, host)
		}
	}
	row, err := dbgen.New(q.Pool).ClaimBackchannelLogout(ctx, dbgen.ClaimBackchannelLogoutParams{LeaseSeconds: lease.Seconds(), BusyHosts: busy})
	if err == nil {
		q.sending[row.Host]++
	}
	return row, err
}

func (q *Queue) release(host string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sending[host]--; q.sending[host] <= 0 {
		delete(q.sending, host)
	}
}

// result is what became of one attempt.
type result struct {
	ok bool
	// retry says that another attempt may work: a timeout, a network error, a
	// 408, a 429 or a 5xx. Every other answer is final.
	retry bool
	// reason names a failure for the audit log: a class of internal/egress,
	// "rejected" (the application answered with a status that is final),
	// "unavailable" (a status that may pass), or "token". It never holds what
	// the application sent.
	reason string
	// dropped is an entry that has no address any more.
	dropped bool
}

func (q *Queue) deliver(ctx context.Context, row dbgen.ClaimBackchannelLogoutRow) error {
	res, err := q.send(ctx, row)
	if err != nil {
		return err // the database: the lease runs out and it is tried again
	}
	if !res.ok && !res.dropped && ctx.Err() != nil {
		return ctx.Err() // stopping: the lease runs out and it is tried again
	}
	// What happened is written down even if the process is stopping.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	db := dbgen.New(q.Pool)
	attempts := int(row.Attempts)
	switch {
	case res.dropped:
		q.Observe(OutcomeDropped, 1)
		return db.DeleteBackchannelLogout(ctx, dbgen.DeleteBackchannelLogoutParams{TenantID: row.TenantID, ID: row.ID})
	case res.ok:
		q.Observe(OutcomeSent, 1)
		q.record(ctx, row.TenantID, row.ClientID, row.UserID, row.SessionID, ActionSent, audit.Success, attempts, "")
		return db.DeleteBackchannelLogout(ctx, dbgen.DeleteBackchannelLogoutParams{TenantID: row.TenantID, ID: row.ID})
	}
	if res.retry && attempts <= len(q.delays) && q.delays[attempts-1].Seconds() < row.SecondsLeft {
		q.Observe(OutcomeRetried, 1)
		return db.RetryBackchannelLogout(ctx, dbgen.RetryBackchannelLogoutParams{TenantID: row.TenantID, ID: row.ID, DelaySeconds: q.delays[attempts-1].Seconds()})
	}
	// The log names the client and the class, never the address or the answer.
	q.Logger.Warn("back-channel logout not delivered", "tenant", logsafe.Clean(row.TenantID), "client", logsafe.Clean(row.ClientID), "attempts", attempts, "reason", res.reason)
	q.Observe(OutcomeFailed, 1)
	q.record(ctx, row.TenantID, row.ClientID, row.UserID, row.SessionID, ActionFailed, audit.Failure, attempts, res.reason)
	return db.DeleteBackchannelLogout(ctx, dbgen.DeleteBackchannelLogoutParams{TenantID: row.TenantID, ID: row.ID})
}

// send makes one attempt. Its error is the database's.
func (q *Queue) send(ctx context.Context, row dbgen.ClaimBackchannelLogoutRow) (result, error) {
	client, err := directory.GetClient(ctx, q.Pool, row.TenantID, row.ClientID)
	if errors.Is(err, directory.ErrNotFound) || err == nil && (client.BackchannelLogoutURI == "" || row.TenantID == directory.SystemTenant) {
		return result{dropped: true}, nil
	}
	if err != nil {
		return result{}, err
	}
	// A new token for every attempt: a new jti and iat, so that an attempt that
	// the application saw but we did not is no replay of the next one.
	logout, err := q.Issuer.Logout(ctx, row.TenantID, q.PublicURL+"/t/"+row.TenantID, token.Logout{
		ClientID: client.ID, Subject: directory.UUIDString(row.UserID), SessionID: directory.UUIDString(row.SessionID),
	})
	if err != nil {
		return result{retry: true, reason: "token"}, nil
	}
	body := url.Values{"logout_token": {logout}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.BackchannelLogoutURI, strings.NewReader(body))
	if err != nil {
		return result{reason: string(egress.BlockedScheme)}, nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "Tugra")
	resp, err := q.Client.Do(req)
	if err != nil {
		class := egress.ClassOf(err)
		return result{retry: class == egress.Timeout || class == egress.Unreachable, reason: string(class)}, nil
	}
	// The body is of no use, but reading it lets the connection be reused. It is
	// limited by the client.
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	switch s := resp.StatusCode; {
	case s >= 200 && s < 300:
		return result{ok: true}, nil
	case s == http.StatusRequestTimeout || s == http.StatusTooManyRequests || s >= 500:
		return result{retry: true, reason: "unavailable"}, nil
	}
	return result{reason: "rejected"}, nil
}

// record writes the audit event of an entry: the session that ended is the
// target, and the details name the client and the user.
func (q *Queue) record(ctx context.Context, tenant, client string, user, session pgtype.UUID, action, outcome string, attempts int, reason string) {
	if q.Audit == nil {
		return
	}
	details := map[string]any{"client": client, "user": directory.UUIDString(user), "attempts": attempts}
	if reason != "" {
		details["reason"] = reason
	}
	q.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target:  audit.Target{Type: "session", ID: directory.UUIDString(session)},
		Details: details,
	})
}

// Purge deletes the entries that ran out of time, and those beyond MaxQueued
// of a tenant (the oldest first), and says so in the audit log and the metrics.
func (q *Queue) Purge(ctx context.Context) error {
	rows, err := dbgen.New(q.Pool).ExpiredBackchannelLogouts(ctx, dbgen.ExpiredBackchannelLogoutsParams{MaxPerTenant: MaxQueued, MaxRows: purgeBatch})
	if err != nil {
		return err
	}
	var expired, dropped int
	for _, row := range rows {
		reason := "queue_full"
		if row.Expired {
			expired++
			reason = "expired"
		} else {
			dropped++
		}
		q.record(ctx, row.TenantID, row.ClientID, row.UserID, row.SessionID, ActionFailed, audit.Failure, int(row.Attempts), reason)
	}
	if expired > 0 {
		q.Observe(OutcomeExpired, expired)
		q.Logger.Warn("back-channel logouts expired before they were sent", "count", expired)
	}
	if dropped > 0 {
		q.Observe(OutcomeDropped, dropped)
		q.Logger.Warn("back-channel logouts dropped because a tenant has too many", "count", dropped)
	}
	return nil
}

// Depth counts the entries that wait to be sent, in all tenants.
func (q *Queue) Depth(ctx context.Context) (int64, error) {
	return dbgen.New(q.Pool).CountBackchannelLogouts(ctx)
}
