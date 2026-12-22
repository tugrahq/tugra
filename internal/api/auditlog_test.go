package api_test

import (
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/audit"
)

func record(f fixture, tenant, action, outcome, actorID, targetType, targetID string, details map[string]any) {
	audit.NewRecorder(f.pool, slog.New(slog.DiscardHandler)).Record(ctx, audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor:  audit.Actor{Type: audit.User, ID: actorID, Realm: tenant},
		Target: audit.Target{Type: targetType, ID: targetID}, Details: details,
	})
}

func eventIDs(r reply) []string {
	out := []string{}
	for _, e := range items(r) {
		out = append(out, e["id"].(string))
	}
	return out
}

func TestAuditEventsPagingIsStable(t *testing.T) {
	f := newFixture(t)
	for i := range 10 {
		record(f, "acme", "user.create", audit.Success, "ada", "user", fmt.Sprint("u", i), nil)
	}
	first := eventIDs(f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?limit=500", nil))
	if len(first) != 10 {
		t.Fatalf("%d events, want 10", len(first))
	}
	var seen []string
	after := ""
	for page := 0; ; page++ {
		path := "/tenants/acme/audit-events?limit=3"
		if after != "" {
			path += "&after=" + url.QueryEscape(after)
		}
		r := f.expect(t, 200, f.root, "GET", path, nil)
		seen = append(seen, eventIDs(r)...)
		// New events arrive between the pages, in this tenant and another.
		record(f, "acme", "user.delete", audit.Success, "bob", "user", fmt.Sprint("late", page), nil)
		record(f, "globex", "user.delete", audit.Success, "bob", "user", "x", nil)
		next, _ := r.body["next"].(string)
		if next == "" {
			break
		}
		after = next
	}
	// Every event that existed at the first page, once and in order. The late
	// ones are newer than the first page and not in it.
	if !slices.Equal(seen, first) {
		t.Errorf("paged %v, first read %v", seen, first)
	}
	// A page that ends exactly at the end has no next.
	r := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?limit=500&to="+url.QueryEscape(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)), nil)
	if _, has := r.body["next"]; has {
		t.Errorf("next on the last page: %v", r.body["next"])
	}
}

func TestAuditEventsFilters(t *testing.T) {
	f := newFixture(t)
	record(f, "acme", "user.sign_in", audit.Failure, "ada", "user", "u1", map[string]any{"reason": "invalid_credentials"})
	record(f, "acme", "user.sign_in", audit.Success, "bob", "user", "u2", nil)
	record(f, "acme", "role.create", audit.Denied, "ada", "role", "admin", map[string]any{"permissions": []string{"tugra:users:read"}})
	record(f, "acme", "client.create", audit.Success, "ada", "client", "u1", nil)
	record(f, "globex", "user.sign_in", audit.Failure, "ada", "user", "u1", nil)

	count := func(query string) int {
		t.Helper()
		return len(items(f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?"+query, nil)))
	}
	all := items(f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events", nil))
	if len(all) != 4 {
		t.Fatalf("%d events, want 4 (the log of globex is not in it)", len(all))
	}
	// Newest first, with the fields of an event.
	if e := all[0]; e["action"] != "client.create" || e["outcome"] != "success" || e["actor"].(map[string]any)["id"] != "ada" || e["actor"].(map[string]any)["type"] != "user" || e["actor"].(map[string]any)["realm"] != "acme" || e["target"].(map[string]any)["type"] != "client" {
		t.Errorf("event %+v", e)
	}
	if d := all[3]["details"].(map[string]any); d["reason"] != "invalid_credentials" {
		t.Errorf("details %+v", d)
	}
	for query, want := range map[string]int{
		"action=user.sign_in": 2, "action=user.sign": 0, "action=USER.SIGN_IN": 0,
		"outcome=failure": 1, "outcome=denied": 1, "outcome=success": 2,
		"actor_id=ada": 3, "actor_id=bob": 1, "actor_id=ad": 0,
		"target_type=user": 2, "target_type=client": 1, "target_id=u1": 2,
		"target_type=user&target_id=u1": 1,
		"action=user.sign_in&outcome=failure&actor_id=ada&target_type=user&target_id=u1": 1,
		"action=user.sign_in&outcome=denied":                                             0,
		"from=2000-01-01T00:00:00Z":                                                      4, "from=2999-01-01T00:00:00Z": 0,
		"to=2999-01-01T00:00:00Z": 4, "to=2000-01-01T00:00:00Z": 0,
		"from=2000-01-01T00:00:00Z&to=2999-01-01T00:00:00Z&limit=2": 2,
		"action=nobody.knows": 0,
	} {
		if got := count(query); got != want {
			t.Errorf("?%s: %d events, want %d", query, got, want)
		}
	}
	// The time range includes from and excludes to.
	at := func(i int) string { return url.QueryEscape(all[i]["at"].(string)) }
	if got := count("from=" + at(1)); got != 2 {
		t.Errorf("from is inclusive: %d events", got)
	}
	if got := count("to=" + at(1)); got != 2 {
		t.Errorf("to is exclusive: %d events", got)
	}
	if got := count("from=" + at(2) + "&to=" + at(0)); got != 2 {
		t.Errorf("range: %d events", got)
	}
	// Characters that mean something in text or SQL are text.
	for _, v := range []string{"%", "_", "' OR 1=1 --", `\`, "é"} {
		if got := count("actor_id=" + url.QueryEscape(v)); got != 0 {
			t.Errorf("actor_id=%q: %d events", v, got)
		}
	}
}

func TestAuditEventsInvalidFilters(t *testing.T) {
	f := newFixture(t)
	record(f, "acme", "user.create", audit.Success, "ada", "user", "u1", nil)
	for _, query := range []string{
		"outcome=ok", "outcome=", "outcome=SUCCESS", "outcome=success&outcome=failure",
		"action=", "actor_id=", "target_type=", "target_id=",
		"action=a&action=b", "actor_id=%00", "actor_id=%ff", "action=a%0Ab", "target_id=" + strings.Repeat("x", 256),
		"from=yesterday", "from=", "from=2026-01-01", "from=0000-01-01T00:00:00Z", "from=0001-01-01T00:00:00Z", "to=1969-12-31T23:59:59Z", "to=1e9", "to=10000-01-01T00:00:00Z",
		"from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", "from=2026-01-01T00:00:00Z&to=2026-01-01T00:00:00Z",
		"from=2026-01-01T00:00:00Z&from=2026-01-02T00:00:00Z",
		"acton=user.create", "actor=ada", "q=ada", "outcome[]=failure",
		"after=abc", "after=0", "after=-1", "after=1.5", "after=01", "after=99999999999999999999",
		"limit=0", "limit=501", "limit=x",
	} {
		f.expectError(t, 400, "invalid_request", f.root, "GET", "/tenants/acme/audit-events?"+query, nil)
	}
}

func TestAuditEventsAccess(t *testing.T) {
	f := newFixture(t)
	record(f, "acme", "user.create", audit.Success, "ada", "user", "acme-user", nil)
	record(f, "globex", "user.create", audit.Success, "ada", "user", "globex-user", nil)
	record(f, "system", "tenant.create", audit.Success, "root", "tenant", "system-secret", nil)

	f.expectError(t, 401, "invalid_token", "", "GET", "/tenants/acme/audit-events", nil)
	// The permission is needed.
	f.expectError(t, 403, "insufficient_permission", f.readonly, "GET", "/tenants/acme/audit-events", nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", "/tenants/acme/audit-events", nil)
	// A tenant sees its own log only.
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events", nil); strings.Contains(r.raw, "globex-user") || !strings.Contains(r.raw, "acme-user") {
		t.Errorf("the log of acme: %s", r.raw)
	}
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/globex/audit-events", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", "/tenants/acme/audit-events", nil)
	// The log of the system realm needs a system caller, with or without every permission.
	f.expectError(t, 401, "invalid_token", f.root, "GET", "/tenants/system/audit-events", nil)
	f.expectError(t, 401, "invalid_token", f.globex, "GET", "/tenants/system/audit-events", nil)
	if r := f.expect(t, 200, f.system, "GET", "/tenants/system/audit-events", nil); !strings.Contains(r.raw, "system-secret") || strings.Contains(r.raw, "acme-user") {
		t.Errorf("the log of the system realm: %s", r.raw)
	}
	// A system caller reads any tenant, and sees only that tenant.
	if r := f.expect(t, 200, f.system, "GET", "/tenants/globex/audit-events", nil); !strings.Contains(r.raw, "globex-user") || strings.Contains(r.raw, "acme-user") {
		t.Errorf("the log of globex: %s", r.raw)
	}
	f.expectError(t, 404, "not_found", f.system, "GET", "/tenants/nobody/audit-events", nil)
	// A filter cannot reach into another log.
	if r := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?target_id=globex-user", nil); len(items(r)) != 0 {
		t.Errorf("filter crossed tenants: %s", r.raw)
	}
	// The log is read only.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, path := range []string{"/tenants/acme/audit-events", "/tenants/acme/audit-events/1"} {
			if r := f.do(t, f.system, method, path, map[string]any{}); r.status != 405 && r.status != 404 {
				t.Errorf("%s %s: %d", method, path, r.status)
			}
		}
	}
	if got := f.expect(t, 200, f.system, "GET", "/tenants/acme/audit-events", nil); len(items(got)) != 1 {
		t.Errorf("events changed: %s", got.raw)
	}
	if got := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events", nil).header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
}

func TestAuditEventsReturnValuesAsText(t *testing.T) {
	f := newFixture(t)
	hostile := `<script>alert(1)</script>"}],"items":[`
	record(f, "acme", "user.update", audit.Success, hostile, "user", hostile, map[string]any{"note": hostile, "n": 5, "list": []string{hostile}})
	r := f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?actor_id="+url.QueryEscape(hostile), nil)
	if strings.Contains(r.raw, "<script>") {
		t.Errorf("markup is not escaped: %s", r.raw)
	}
	e := items(r)[0]
	if e["actor"].(map[string]any)["id"] != hostile || e["target"].(map[string]any)["id"] != hostile || e["details"].(map[string]any)["note"] != hostile {
		t.Errorf("the value changed: %+v", e)
	}
	if ct := r.header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type %q", ct)
	}
	// A truncated event says so.
	record(f, "acme", "user.update", audit.Success, "ada", "user", "big", map[string]any{"huge": strings.Repeat("x", 5000), "small": "kept"})
	r = f.expect(t, 200, f.root, "GET", "/tenants/acme/audit-events?target_id=big", nil)
	if d := items(r)[0]["details"].(map[string]any); d["truncated"] != true || d["small"] != "kept" || d["huge"] != nil {
		t.Errorf("details %+v", d)
	}
}
