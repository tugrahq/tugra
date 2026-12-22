package audit

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// Defaults of Purger. A batch is small, so that a delete holds its row locks
// for a few milliseconds, and a run is capped, so that a large backlog is
// removed over several runs of the maintenance task.
const (
	defaultBatch      = 1000
	defaultMaxBatches = 100
	batchPause        = 50 * time.Millisecond
)

// Purger deletes the events that are older than the retention. There is one
// retention for the whole instance. With Keep zero nothing is ever deleted.
type Purger struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	// Keep is how long an event is kept.
	Keep time.Duration
	// Batch is the most events one delete removes, MaxBatches the most deletes
	// of one run. Zero takes the defaults.
	Batch, MaxBatches int
	// Now is the clock; time.Now if nil.
	Now func() time.Time
}

// Purge deletes events older than Keep, oldest first, in batches. It is safe
// to run on every replica at once: a batch skips the rows that another replica
// is deleting, and it does not block the writing of events. A run that deleted
// something logs how many events went and the cut-off time. It never logs
// the events.
func (p *Purger) Purge(ctx context.Context) error {
	if p.Keep <= 0 {
		return nil
	}
	batch, maxBatches, now := p.Batch, p.MaxBatches, p.Now
	if batch <= 0 {
		batch = defaultBatch
	}
	if maxBatches <= 0 {
		maxBatches = defaultMaxBatches
	}
	if now == nil {
		now = time.Now
	}
	cutoff := now().Add(-p.Keep).UTC()
	params := dbgen.PurgeAuditEventsParams{Cutoff: pgtype.Timestamptz{Time: cutoff, Valid: true}, MaxRows: int32(batch)}
	db := dbgen.New(p.Pool)
	var total int64
	more := false
	var err error
	for i := 0; i < maxBatches; i++ {
		var n int64
		if n, err = db.PurgeAuditEvents(ctx, params); err != nil {
			break
		}
		total += n
		if n < int64(batch) {
			break
		}
		if i == maxBatches-1 {
			more = true
			break
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(batchPause):
		}
		if err != nil {
			break
		}
	}
	// Also after a failure: what was deleted must leave a trace.
	if total > 0 {
		p.Logger.Info("audit events purged", "count", total, "cutoff", cutoff.Format(time.RFC3339), "more", more)
	}
	return err
}
