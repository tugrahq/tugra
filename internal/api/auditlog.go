package api

import (
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// maxFilterText is the longest value of an id or name filter, in characters.
const maxFilterText = 255

var auditFilters = []queryParam{
	{"from", "Only events at or after this time, RFC 3339.", map[string]any{"type": "string", "format": "date-time"}},
	{"to", "Only events before this time, RFC 3339. Not before `from`.", map[string]any{"type": "string", "format": "date-time"}},
	{"action", "Only events with exactly this action, such as `user.sign_in`.", map[string]any{"type": "string", "minLength": 1, "maxLength": maxFilterText, "pattern": directory.NoControlPattern}},
	{"outcome", "Only events with this outcome.", map[string]any{"type": "string", "enum": []string{audit.Success, audit.Failure, audit.Denied}}},
	{"actor_id", "Only events whose actor has exactly this id.", map[string]any{"type": "string", "minLength": 1, "maxLength": maxFilterText, "pattern": directory.NoControlPattern}},
	{"target_type", "Only events whose target has exactly this type, such as `user`.", map[string]any{"type": "string", "minLength": 1, "maxLength": maxFilterText, "pattern": directory.NoControlPattern}},
	{"target_id", "Only events whose target has exactly this id.", map[string]any{"type": "string", "minLength": 1, "maxLength": maxFilterText, "pattern": directory.NoControlPattern}},
}

// listAuditEvents reads the log of the tenant of the path, which the token was
// already checked against: a tenant token reads its own tenant, the log of the
// system realm needs a system token. Nothing here writes.
func listAuditEvents(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	var before int64
	if after != "" {
		if before, err = strconv.ParseInt(after, 10, 64); err != nil || before < 1 || strconv.FormatInt(before, 10) != after {
			return nil, invalid("after is not an event id")
		}
	}
	f, err := auditFilterOf(c.r.URL.Query())
	if err != nil {
		return nil, err
	}
	rows, err := audit.Query(c.ctx(), c.pool, c.tenant, f, before, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(e audit.Stored) string { return strconv.FormatInt(e.ID, 10) })
	out := auditEventList{Items: make([]auditEventBody, len(rows)), Next: next}
	for i, e := range rows {
		out.Items[i] = auditEventBody{
			ID: strconv.FormatInt(e.ID, 10), At: e.At.UTC().Format(time.RFC3339Nano), Action: e.Action, Outcome: e.Outcome,
			Actor:  auditParty{Type: e.Actor.Type, ID: e.Actor.ID, Realm: e.Actor.Realm},
			Target: auditParty{Type: e.Target.Type, ID: e.Target.ID}, Details: e.Details,
		}
	}
	return out, nil
}

// auditFilterOf reads and checks the filters. A parameter that is unknown,
// repeated, empty or malformed is refused: a filter that is dropped would show
// more than the caller asked for.
func auditFilterOf(q url.Values) (audit.Filter, error) {
	known := map[string]bool{"limit": true, "after": true}
	for _, p := range auditFilters {
		known[p.name] = true
	}
	for name, values := range q {
		if !known[name] {
			return audit.Filter{}, invalid("a query parameter is not known to this list")
		}
		if len(values) != 1 {
			return audit.Filter{}, invalid("%s is given more than once", name)
		}
	}
	var f audit.Filter
	var err error
	if f.From, err = timeOf(q, "from"); err != nil {
		return f, err
	}
	if f.To, err = timeOf(q, "to"); err != nil {
		return f, err
	}
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return f, invalid("from is not before to")
	}
	for name, dst := range map[string]*string{"action": &f.Action, "actor_id": &f.ActorID, "target_type": &f.TargetType, "target_id": &f.TargetID} {
		if *dst, err = textOf(q, name); err != nil {
			return f, err
		}
	}
	if f.Outcome, err = textOf(q, "outcome"); err != nil {
		return f, err
	}
	switch f.Outcome {
	case "", audit.Success, audit.Failure, audit.Denied:
	default:
		return f, invalid("outcome is success, failure or denied")
	}
	return f, nil
}

// timeOf reads an RFC 3339 time, 1970 or later: no event is older, and the zero
// time of Go, which means that a time is absent, stays out. The zero time is returned if the
// parameter is absent.
func timeOf(q url.Values, name string) (time.Time, error) {
	if !q.Has(name) {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, q.Get(name))
	if err != nil || t.Before(time.Unix(0, 0)) || t.Year() > 9999 {
		return time.Time{}, invalid("%s is a time in RFC 3339, such as 2026-01-31T12:00:00Z", name)
	}
	return t, nil
}

// textOf reads a value that is matched exactly: text that PostgreSQL stores,
// not empty, not long, without control characters.
func textOf(q url.Values, name string) (string, error) {
	if !q.Has(name) {
		return "", nil
	}
	s := q.Get(name)
	if s == "" || utf8.RuneCountInString(s) > maxFilterText || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return "", invalid("%s is text of 1 to %d characters without control characters", name, maxFilterText)
	}
	return s, nil
}
