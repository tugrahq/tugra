package sms

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/logsafe"
)

// What happens to a queued message, for the metrics.
const (
	OutcomeSent    = "sent"
	OutcomeRetried = "retried"
	// OutcomeFailed is a message that was given up after the last attempt.
	OutcomeFailed  = "failed"
	OutcomeExpired = "expired"
)

// ErrNoRecipient reports that the user has no number to send to: the user does
// not exist, is suspended or deleted, or has no number.
var ErrNoRecipient = errors.New("the user cannot get text messages")

const (
	// lease is how long a claimed message is left alone. It is longer than one
	// attempt takes. A replica that stops in between leaves it to the others.
	lease   = time.Minute
	workers = 2
	poll    = 5 * time.Second
)

// retryDelays are the waits after each failed attempt. There is one attempt
// more than there are delays. A code lives 10 minutes, so the last attempt is
// early enough to still be of use.
var retryDelays = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 5 * time.Minute}

// Text is a message to the number of one user.
type Text struct {
	Tenant string
	User   pgtype.UUID
	Text   string
	// TTL is how long the message is worth sending.
	TTL time.Duration
}

// QueueOptions are what a Queue needs.
type QueueOptions struct {
	Pool   *pgxpool.Pool
	Store  *Store
	Box    *encrypt.Box
	Sender *Sender
	Logger *slog.Logger
	// Observe counts outcomes. It may be nil.
	Observe func(outcome string, n int)
}

// Queue keeps messages in the database until they are sent, so that a slow or
// broken webhook does not hold up a request. All replicas share it. A message
// is sent at least once: one whose delivery is cut off is sent again, with the
// same request id.
type Queue struct {
	QueueOptions
	wake chan struct{}
}

// NewQueue returns a Queue. Messages are sent only while Run runs.
func NewQueue(o QueueOptions) *Queue {
	if o.Observe == nil {
		o.Observe = func(string, int) {}
	}
	return &Queue{QueueOptions: o, wake: make(chan struct{}, workers)}
}

// payloadUse binds an encrypted payload to its row.
func payloadUse(tenant, id string) string { return "sms_queue/" + tenant + "/" + id }

// Enqueue writes a message to the queue. It does not connect to the webhook. It
// returns ErrNotConfigured if there is no webhook, and ErrNoRecipient if the
// user has no number or cannot get messages.
func (q *Queue) Enqueue(ctx context.Context, t Text) error {
	if t.Tenant == "" || t.Text == "" || t.TTL <= 0 {
		return errors.New("sms: tenant, text and a positive ttl are required")
	}
	if ok, err := q.Store.Enabled(ctx); err != nil {
		return err
	} else if !ok {
		return ErrNotConfigured
	}
	err := pgx.BeginFunc(ctx, q.Pool, func(tx pgx.Tx) error {
		db := dbgen.New(tx)
		to, err := db.LockSMSRecipient(ctx, dbgen.LockSMSRecipientParams{TenantID: t.Tenant, UserID: t.User})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoRecipient
		}
		if err != nil {
			return err
		}
		id := rand.Text()
		plain, err := json.Marshal(Message{To: to, Text: t.Text, Tenant: t.Tenant, RequestID: id})
		if err != nil {
			return err
		}
		return db.AddSMS(ctx, dbgen.AddSMSParams{
			TenantID: t.Tenant, ID: id, UserID: t.User,
			Payload: q.Box.Seal(plain, payloadUse(t.Tenant, id)), TtlSeconds: t.TTL.Seconds(),
		})
	})
	if err != nil {
		return err
	}
	select {
	case q.wake <- struct{}{}:
	default: // every worker has been told
	}
	return nil
}

// Run sends queued messages until ctx ends.
func (q *Queue) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			ticker := time.NewTicker(poll)
			defer ticker.Stop()
			for {
				if err := q.DeliverDue(ctx); err != nil && ctx.Err() == nil {
					q.Logger.Error("SMS queue failed", "error", err.Error())
				}
				select {
				case <-ctx.Done():
					return
				case <-q.wake:
				case <-ticker.C:
				}
			}
		})
	}
	wg.Wait()
}

// DeliverDue sends the messages that are due, one after the other. The error is
// one of the database: a message that is not sent is not an error.
func (q *Queue) DeliverDue(ctx context.Context) error {
	for ctx.Err() == nil {
		row, err := dbgen.New(q.Pool).ClaimSMS(ctx, lease.Seconds())
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := q.deliver(ctx, row); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (q *Queue) deliver(ctx context.Context, row dbgen.ClaimSMSRow) error {
	sendErr := q.send(ctx, row)
	if sendErr != nil && ctx.Err() != nil {
		return ctx.Err() // stopping: the lease runs out and it is tried again
	}
	// What happened is written down even if the process is stopping.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	db := dbgen.New(q.Pool)
	outcome := OutcomeSent
	if sendErr != nil {
		outcome = OutcomeRetried
		if int(row.Attempts) > len(retryDelays) {
			outcome = OutcomeFailed
		}
		// The error names a step, never the number or the text.
		q.Logger.Warn("SMS not sent", "tenant", logsafe.Clean(row.TenantID), "attempt", row.Attempts, "outcome", outcome, "error", sendErr.Error())
	}
	q.Observe(outcome, 1)
	if outcome == OutcomeRetried {
		return db.RetrySMS(ctx, dbgen.RetrySMSParams{TenantID: row.TenantID, ID: row.ID, DelaySeconds: retryDelays[row.Attempts-1].Seconds()})
	}
	return db.DeleteSMS(ctx, dbgen.DeleteSMSParams{TenantID: row.TenantID, ID: row.ID})
}

func (q *Queue) send(ctx context.Context, row dbgen.ClaimSMSRow) error {
	plain, err := q.Box.Open(row.Payload, payloadUse(row.TenantID, row.ID))
	if err != nil {
		return fmt.Errorf("the payload cannot be read: %w", err)
	}
	var m Message
	if err := json.Unmarshal(plain, &m); err != nil {
		return errors.New("the payload cannot be read")
	}
	cfg, err := q.Store.Effective(ctx)
	if err != nil {
		return err
	}
	return q.Sender.Send(ctx, cfg, m)
}

// Purge drops the messages that expired.
func (q *Queue) Purge(ctx context.Context) error {
	expired, err := dbgen.New(q.Pool).PurgeExpiredSMS(ctx)
	if err != nil {
		return err
	}
	if expired > 0 {
		q.Observe(OutcomeExpired, int(expired))
		q.Logger.Warn("SMS expired before they were sent", "count", expired)
	}
	return nil
}

// Reencrypt encrypts the payloads that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once.
func (q *Queue) Reencrypt(ctx context.Context) (int, error) {
	db := dbgen.New(q.Pool)
	rows, err := db.SMSToReencrypt(ctx, q.Box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		use := payloadUse(row.TenantID, row.ID)
		plain, err := q.Box.Open(row.Payload, use)
		if err != nil {
			failed = append(failed, fmt.Errorf("a queued SMS of %s: %w", row.TenantID, err))
			continue
		}
		n, err := db.ReencryptSMS(ctx, dbgen.ReencryptSMSParams{
			TenantID: row.TenantID, ID: row.ID, Previous: row.Payload, Payload: q.Box.Seal(plain, use),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the payloads that are not encrypted with the current key.
func (q *Queue) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(q.Pool).CountSMSToReencrypt(ctx, q.Box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (q *Queue) Name() string { return "queued text messages" }

// Unreadable counts the payloads that no configured encryption key can read.
func (q *Queue) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(q.Pool).CountSMSUnderUnknownKey(ctx, q.Box.Prefixes())
}
