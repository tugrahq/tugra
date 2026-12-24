// Package audit records who did what. Events hold ids, names and states, never
// passwords, tokens or secrets.
package audit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Outcomes.
const (
	Success = "success"
	// Failure is an attempt that did not work, such as a wrong password.
	Failure = "failure"
	// Denied is a change that the caller may not make.
	Denied = "denied"
)

// Actor types. A client that acts for no user, and a user who signs in or
// changes their own password, are both the actor of what they do.
const (
	User      = "user"
	Client    = "client"
	Anonymous = "anonymous"
	// Configuration is the configuration file, applied at startup.
	Configuration = "configuration"
	// CommandLine is a command of the binary, run by whoever operates it.
	CommandLine = "command_line"
	// SCIM is a client that provisions users for an identity source. Its id is
	// the client id, its realm the tenant.
	SCIM = "scim"
)

const (
	writeTimeout = 5 * time.Second
	maxDetails   = 4096
)

// Event is something that happened. Tenant is the realm whose log it belongs to.
type Event struct {
	Tenant, Action, Outcome string
	Actor                   Actor
	Target                  Target
	// Details are small facts such as the permissions of a role. Keys that name
	// a secret are dropped, and so is what cannot be stored, which adds
	// truncated to the rest.
	Details map[string]any
}

// Actor is who did it. Realm is where the actor is known: a tenant, or system.
type Actor struct{ Type, ID, Realm string }

// Target is what it was done to.
type Target struct{ Type, ID string }

// Recorder writes events.
type Recorder struct {
	pool   *pgxpool.Pool
	logger *slog.Logger
	// Observe, if set, is told of every event, also when it cannot be stored.
	// Set it before the recorder is used.
	Observe func(action, outcome string)
	// Notify, if set, is told of every event after it was stored, also when it
	// could not be stored, so that a notice does not depend on the log. It runs
	// in the request that made the event, with a context that outlives it, and
	// must neither fail nor take long. Set it before the recorder is used.
	Notify func(ctx context.Context, e Event)
	// Limiter, if set, caps RecordAnonymousFailure. Set it before the recorder
	// is used. Without it every failure is written.
	Limiter *ratelimit.Limiter
}

// NewRecorder returns a Recorder that writes to pool.
func NewRecorder(pool *pgxpool.Pool, logger *slog.Logger) *Recorder {
	return &Recorder{pool: pool, logger: logger}
}

// Record stores the event. It is called after what it describes happened, so a
// failure to store it is logged, with the event, and cannot undo the action. It
// outlives a request that was cancelled.
func (r *Recorder) Record(ctx context.Context, e Event) {
	if r.Observe != nil {
		r.Observe(e.Action, e.Outcome)
	}
	detached := context.WithoutCancel(ctx)
	if r.Notify != nil {
		defer r.Notify(detached, e)
	}
	ctx, cancel := context.WithTimeout(detached, writeTimeout)
	defer cancel()
	details, err := encode(e.Details)
	if err == nil {
		err = dbgen.New(r.pool).InsertAuditEvent(ctx, dbgen.InsertAuditEventParams{
			TenantID: e.Tenant, Action: e.Action, Outcome: e.Outcome,
			ActorType: e.Actor.Type, ActorID: e.Actor.ID, ActorRealm: e.Actor.Realm,
			TargetType: e.Target.Type, TargetID: storable(e.Target.ID), Details: details,
		})
	}
	if err != nil {
		r.logger.Error("cannot record an audit event", "tenant", logsafe.Clean(e.Tenant), "action", logsafe.Clean(e.Action), "outcome", logsafe.Clean(e.Outcome),
			"actor", logsafe.Clean(e.Actor.Type+":"+e.Actor.ID), "target", logsafe.Clean(e.Target.Type+":"+e.Target.ID), "error", err.Error())
	}
}

// RecordAnonymousFailure stores a failure of a caller who proved nothing, such
// as a wrong password, and who can make it as often as they like. Each address
// and each realm has a budget of events for a window (ratelimit.AnonymousFailure).
// Beyond it the event is only counted for the metrics, and one event says that
// failures were left out, so the log cannot be filled from outside and a flood
// is still visible. The first failures of a window are written as before. ip may
// be invalid if it is not known.
func (r *Recorder) RecordAnonymousFailure(ctx context.Context, ip netip.Addr, e Event) {
	if r.Limiter == nil {
		r.Record(ctx, e)
		return
	}
	_, err := r.Limiter.Allow(ctx, ratelimit.AnonymousFailure, e.Tenant, ratelimit.Subjects{Source: ip})
	if err == nil {
		r.Record(ctx, e)
		return
	}
	var limited *ratelimit.LimitedError
	if !errors.As(err, &limited) {
		// The counters cannot be read: keep the event rather than lose it.
		r.logger.Error("cannot count an anonymous failure", "tenant", logsafe.Clean(e.Tenant), "error", err.Error())
		r.Record(ctx, e)
		return
	}
	if r.Observe != nil {
		r.Observe(e.Action, e.Outcome)
	}
	if !limited.Started {
		return
	}
	// The start of a cap is written once, and a few of them for a realm.
	if _, err := r.Limiter.Allow(ctx, ratelimit.AnonymousSummary, e.Tenant, ratelimit.Subjects{}); err != nil {
		return
	}
	scope := "address"
	if limited.Counter == "tenant" {
		scope = "realm"
	}
	rule := ratelimit.AnonymousFailure.Source
	if scope == "realm" {
		rule = ratelimit.AnonymousFailure.Tenant
	}
	r.Record(ctx, Event{
		Tenant: e.Tenant, Action: e.Action, Outcome: Failure, Actor: e.Actor, Target: e.Target,
		Details: map[string]any{"reason": "failures_not_recorded", "scope": scope, "limit": rule.Max, "window_seconds": int(rule.Window.Seconds())},
	})
}

// secretWords mark keys of details that must not be stored.
var secretWords = []string{"password", "secret", "token", "hash", "key", "credential"}

// plainKeys are keys of details that name a secret and hold a fact about it, not
// the secret: they are kept.
var plainKeys = []string{"password_cleared"}

func encode(details map[string]any) ([]byte, error) {
	kept := make(map[string]any, len(details))
	for k, v := range details {
		lower := strings.ToLower(k)
		drop := false
		for _, w := range secretWords {
			if slices.Contains(plainKeys, lower) {
				break
			}
			drop = drop || strings.Contains(lower, w)
		}
		if !drop {
			kept[k] = v
		}
	}
	raw, err := json.Marshal(kept)
	if err != nil || fits(raw) {
		return raw, err
	}
	return truncate(kept)
}

// fits reports whether the database keeps raw as details. jsonb refuses NUL.
func fits(raw []byte) bool {
	return len(raw) <= maxDetails && !bytes.Contains(raw, []byte(`\u0000`))
}

// truncate keeps the details that fit, the smallest first. A caller chooses
// some of them, and must not be able to keep an event out of the log.
func truncate(details map[string]any) ([]byte, error) {
	sizes := make(map[string]int, len(details))
	for k, v := range details {
		raw, _ := json.Marshal(v) // the caller has encoded all of them
		sizes[k] = len(raw)
	}
	kept := map[string]any{"truncated": true}
	for _, k := range slices.SortedFunc(maps.Keys(details), func(a, b string) int {
		return cmp.Or(cmp.Compare(sizes[a], sizes[b]), cmp.Compare(a, b))
	}) {
		kept[k] = details[k]
		if raw, _ := json.Marshal(kept); !fits(raw) {
			delete(kept, k)
		}
	}
	return json.Marshal(kept)
}

// storable removes what a text column refuses.
func storable(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// Stored is an event as it was stored.
type Stored struct {
	ID              int64
	At              time.Time
	Action, Outcome string
	Actor           Actor
	Target          Target
	Details         map[string]any
}

// Filter narrows a query. An empty field does not filter. The time range is
// From <= time < To.
type Filter struct {
	From, To                                       time.Time
	Action, Outcome, ActorID, TargetType, TargetID string
}

// List returns up to limit events of tenant, newest first, older than the event
// id before. Pass 0 for the first page.
func List(ctx context.Context, pool *pgxpool.Pool, tenant string, before int64, limit int) ([]Stored, error) {
	return Query(ctx, pool, tenant, Filter{}, before, limit)
}

// Query is List for the events that match f. Events are ordered by id and the
// cursor is an id, so a page does not change when events are added: every event
// that was there when the first page was read is returned once.
func Query(ctx context.Context, pool *pgxpool.Pool, tenant string, f Filter, before int64, limit int) ([]Stored, error) {
	text := func(s string) pgtype.Text { return pgtype.Text{String: s, Valid: s != ""} }
	at := func(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()} }
	rows, err := dbgen.New(pool).ListAuditEvents(ctx, dbgen.ListAuditEventsParams{
		TenantID: tenant, Before: before, MaxRows: int32(limit),
		FromAt: at(f.From), ToAt: at(f.To), Action: text(f.Action), Outcome: text(f.Outcome),
		ActorID: text(f.ActorID), TargetType: text(f.TargetType), TargetID: text(f.TargetID),
	})
	if err != nil {
		return nil, err
	}
	out := make([]Stored, len(rows))
	for i, row := range rows {
		out[i] = Stored{
			ID: row.ID, At: row.At.Time, Action: row.Action, Outcome: row.Outcome,
			Actor:  Actor{Type: row.ActorType, ID: row.ActorID, Realm: row.ActorRealm},
			Target: Target{Type: row.TargetType, ID: row.TargetID},
		}
		if err := json.Unmarshal(row.Details, &out[i].Details); err != nil {
			return nil, err
		}
	}
	return out, nil
}
