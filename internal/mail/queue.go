package mail

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/i18n"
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

// ErrNoRecipient reports that the user cannot get a message: the user does not
// exist, is suspended or deleted, or has no usable email address.
var ErrNoRecipient = errors.New("the user cannot get email")

// MaxTTL is how long a message is tried at most, whatever its link allows.
const MaxTTL = 24 * time.Hour

const (
	// lease is how long a claimed message is left alone. It is longer than one
	// attempt takes. A replica that stops in between leaves it to the others.
	lease   = time.Minute
	workers = 4
	// perTenant is how many messages of one tenant a replica sends at once, so
	// that a tenant with a slow server leaves the other workers free.
	perTenant = 2
	poll      = 5 * time.Second
)

// retryDelays are the waits after each failed attempt. There is one attempt
// more than there are delays.
var retryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute, 2 * time.Hour}

// Email is a message to one user. The address is the one of the user.
type Email struct {
	Tenant string
	User   pgtype.UUID
	// Kind names the flow, such as "password_reset". It is in the log.
	Kind    string
	Content Content
	// Address, if set, is where the message goes instead of the current address
	// of the user. It is for a notice to an address that the user has left.
	Address string
	// TTL is how long the message is worth sending, MaxTTL at most.
	TTL time.Duration
}

// QueueOptions are what a Queue needs.
type QueueOptions struct {
	Pool   *pgxpool.Pool
	Store  *Store
	Box    *encrypt.Box
	Sender Sender
	// PublicURL is the base of every link, without a trailing slash.
	PublicURL string
	Logger    *slog.Logger
	// Observe counts outcomes. It may be nil.
	Observe func(outcome string, n int)
}

// Queue keeps messages in the database until they are sent, so that a slow or
// broken server does not hold up a request. All replicas share it. A message is
// sent at least once: one whose delivery is cut off is sent again.
type Queue struct {
	QueueOptions
	wake chan struct{}

	mu      sync.Mutex
	sending map[string]int // messages being sent, by tenant
}

// NewQueue returns a Queue. Messages are sent only while Run runs.
func NewQueue(o QueueOptions) *Queue {
	if o.Observe == nil {
		o.Observe = func(string, int) {}
	}
	return &Queue{QueueOptions: o, wake: make(chan struct{}, workers), sending: map[string]int{}}
}

// payloadUse binds an encrypted payload to its row.
func payloadUse(tenant, id string) string { return "email_queue/" + tenant + "/" + id }

// Enqueue writes a message to the queue. It does not connect to any server. It
// returns ErrNotConfigured or ErrNoRecipient if the message could never be
// sent.
func (q *Queue) Enqueue(ctx context.Context, e Email) error {
	switch {
	case e.Tenant == "" || e.Kind == "" || e.TTL <= 0:
		return errors.New("mail: tenant, kind and a positive ttl are required")
	case strings.ContainsFunc(i18n.Text(i18n.Default, e.Content.Subject), unicode.IsControl) || i18n.Text(i18n.Default, e.Content.Subject) == "":
		return errors.New("mail: a subject is one line of text")
	case e.Content.Path != "" && !strings.HasPrefix(e.Content.Path, "/"):
		return errors.New("mail: the path of a link starts with /")
	case e.Content.Path != "" && e.Content.Action.Key() == "":
		return errors.New("mail: a link has a label")
	case e.Address != "" && !ValidAddress(e.Address):
		return ErrNoRecipient
	}
	if _, err := q.Store.Effective(ctx, e.Tenant); err != nil {
		return err
	}
	brand, err := directory.GetBranding(ctx, q.Pool, e.Tenant)
	if err != nil {
		return err
	}
	err = pgx.BeginFunc(ctx, q.Pool, func(tx pgx.Tx) error {
		db := dbgen.New(tx)
		to, err := db.LockEmailRecipient(ctx, dbgen.LockEmailRecipientParams{TenantID: e.Tenant, ID: e.User})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !ValidAddress(to)) {
			return ErrNoRecipient
		}
		if err != nil {
			return err
		}
		locale, err := db.MessageLocale(ctx, dbgen.MessageLocaleParams{TenantID: e.Tenant, ID: e.User})
		if err != nil {
			return err
		}
		m, err := render(locale, brand.PageTitle, q.PublicURL, e.Content)
		if err != nil {
			return fmt.Errorf("mail: render: %w", err)
		}
		m.To = cmp.Or(e.Address, to)
		plain, err := json.Marshal(m)
		if err != nil {
			return err
		}
		id := rand.Text()
		return db.AddEmail(ctx, dbgen.AddEmailParams{
			TenantID: e.Tenant, ID: id, UserID: e.User, Kind: e.Kind,
			Payload: q.Box.Seal(plain, payloadUse(e.Tenant, id)), TtlSeconds: min(e.TTL, MaxTTL).Seconds(),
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

// Run sends queued messages until ctx ends. Several messages are sent at once,
// so that one slow server does not hold up the others.
func (q *Queue) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			ticker := time.NewTicker(poll)
			defer ticker.Stop()
			for {
				if err := q.DeliverDue(ctx); err != nil && ctx.Err() == nil {
					q.Logger.Error("email queue failed", "error", err.Error())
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
		row, err := q.claim(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		err = q.deliver(ctx, row)
		q.release(row.TenantID)
		if err != nil {
			return err
		}
	}
	return ctx.Err()
}

// claim takes the next message of a tenant that has not reached perTenant. It
// holds the lock while it asks, so that two workers cannot both take the last
// place of a tenant.
func (q *Queue) claim(ctx context.Context) (dbgen.ClaimEmailRow, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	busy := []string{} // not nil: that would be NULL and match nothing
	for tenant, n := range q.sending {
		if n >= perTenant {
			busy = append(busy, tenant)
		}
	}
	row, err := dbgen.New(q.Pool).ClaimEmail(ctx, dbgen.ClaimEmailParams{LeaseSeconds: lease.Seconds(), BusyTenants: busy})
	if err == nil {
		q.sending[row.TenantID]++
	}
	return row, err
}

func (q *Queue) release(tenant string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.sending[tenant]--; q.sending[tenant] <= 0 {
		delete(q.sending, tenant)
	}
}

func (q *Queue) deliver(ctx context.Context, row dbgen.ClaimEmailRow) error {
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
		// The error names a step or a row, never the recipient or the content.
		q.Logger.Warn("email not sent", "tenant", logsafe.Clean(row.TenantID), "kind", row.Kind, "attempt", row.Attempts, "outcome", outcome, "error", sendErr.Error())
	}
	q.Observe(outcome, 1)
	if outcome == OutcomeRetried {
		return db.RetryEmail(ctx, dbgen.RetryEmailParams{TenantID: row.TenantID, ID: row.ID, DelaySeconds: retryDelays[row.Attempts-1].Seconds()})
	}
	return db.DeleteEmail(ctx, dbgen.DeleteEmailParams{TenantID: row.TenantID, ID: row.ID})
}

func (q *Queue) send(ctx context.Context, row dbgen.ClaimEmailRow) error {
	plain, err := q.Box.Open(row.Payload, payloadUse(row.TenantID, row.ID))
	if err != nil {
		return fmt.Errorf("the payload cannot be read: %w", err)
	}
	var m Message
	if err := json.Unmarshal(plain, &m); err != nil {
		return errors.New("the payload cannot be read")
	}
	cfg, err := q.Store.Effective(ctx, row.TenantID)
	if err != nil {
		return err
	}
	return q.Sender.Send(ctx, cfg, m)
}

// Purge drops the messages that expired and those of users who were deleted or
// suspended.
func (q *Queue) Purge(ctx context.Context) error {
	db := dbgen.New(q.Pool)
	if _, err := db.PurgeDeletedUserEmails(ctx); err != nil {
		return err
	}
	expired, err := db.PurgeExpiredEmails(ctx)
	if err != nil {
		return err
	}
	if expired > 0 {
		q.Observe(OutcomeExpired, int(expired))
		q.Logger.Warn("emails expired before they were sent", "count", expired)
	}
	return nil
}

// Reencrypt encrypts the payloads that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once. A
// payload it cannot read stays as it is and is in the error.
func (q *Queue) Reencrypt(ctx context.Context) (int, error) {
	db := dbgen.New(q.Pool)
	rows, err := db.EmailsToReencrypt(ctx, q.Box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		use := payloadUse(row.TenantID, row.ID)
		plain, err := q.Box.Open(row.Payload, use)
		if err != nil {
			failed = append(failed, fmt.Errorf("a queued email of %s: %w", row.TenantID, err))
			continue
		}
		n, err := db.ReencryptEmail(ctx, dbgen.ReencryptEmailParams{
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
	return dbgen.New(q.Pool).CountEmailsToReencrypt(ctx, q.Box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (q *Queue) Name() string { return "queued emails" }

// Unreadable counts the payloads that no configured encryption key can read.
func (q *Queue) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(q.Pool).CountEmailsUnderUnknownKey(ctx, q.Box.Prefixes())
}
