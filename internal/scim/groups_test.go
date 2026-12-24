package scim_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"

func (f fixture) group(t *testing.T, name string, members ...string) reply {
	t.Helper()
	list := make([]any, len(members))
	for i, m := range members {
		list[i] = map[string]any{"value": m}
	}
	return f.do(t, f.scim, "POST", "/Groups", map[string]any{"schemas": []string{groupSchema}, "displayName": name, "members": list}).wantStatus(t, 201)
}

func (f fixture) newUser(t *testing.T, name string) string {
	t.Helper()
	return f.create(t, map[string]any{"userName": name + "@example.com"}).str("id")
}

// members returns the ids of the members in an answer, sorted.
func members(r reply) []string {
	var out []string
	list, _ := r.body["members"].([]any)
	for _, m := range list {
		out = append(out, m.(map[string]any)["value"].(string))
	}
	slices.Sort(out)
	return out
}

func sorted(ids ...string) []string {
	slices.Sort(ids)
	return ids
}

func (f fixture) roles(t *testing.T, id string) []string {
	t.Helper()
	access, err := directory.UserAccess(ctx, f.pool, "acme", mustUUID(t, id))
	if err != nil {
		t.Fatal(err)
	}
	return access.Roles
}

func TestGroupLifecycle(t *testing.T) {
	f := newFixture(t)
	alice, bob := f.newUser(t, "alice"), f.newUser(t, "bob")
	g := f.group(t, "Engineering Team", alice)
	if g.str("id") != "engineering-team" || g.str("displayName") != "Engineering Team" {
		t.Fatalf("created: %s", g.raw)
	}
	if g.header.Get("Location") != publicURL+"/t/acme/scim/v2/Groups/engineering-team" {
		t.Errorf("Location %q", g.header.Get("Location"))
	}
	if meta := g.body["meta"].(map[string]any); meta["resourceType"] != "Group" {
		t.Errorf("meta: %s", g.raw)
	}
	if m := g.body["members"].([]any)[0].(map[string]any); m["value"] != alice || m["type"] != "User" || m["$ref"] != publicURL+"/t/acme/scim/v2/Users/"+alice {
		t.Errorf("member: %s", g.raw)
	}
	if !slices.Equal(f.roles(t, alice), []string{"engineering-team"}) {
		t.Errorf("alice holds %v", f.roles(t, alice))
	}
	perms, err := directory.RolePermissions(ctx, f.pool, "acme", "engineering-team")
	if err != nil || len(perms) != 0 {
		t.Errorf("a group has no permissions: %v %v", perms, err)
	}

	// Entra adds and removes members like this.
	r := f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("Add", "members", []any{map[string]any{"value": bob}}))).wantStatus(t, 200)
	if !slices.Equal(members(r), sorted(alice, bob)) {
		t.Errorf("after add: %s", r.raw)
	}
	r = f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("Remove", "members", []any{map[string]any{"value": alice}}))).wantStatus(t, 200)
	if !slices.Equal(members(r), []string{bob}) || len(f.roles(t, alice)) != 0 {
		t.Errorf("after remove: %s", r.raw)
	}
	// Okta removes with a filter, and renames with replace.
	f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("add", "members", []any{map[string]any{"value": alice}}))).wantStatus(t, 200)
	r = f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("remove", `members[value eq "`+strings.ToUpper(alice)+`"]`, nil), op("replace", "displayName", "Engineers"))).wantStatus(t, 200)
	if r.str("displayName") != "Engineers" || r.str("id") != "engineering-team" || !slices.Equal(members(r), []string{bob}) {
		t.Errorf("after the filter: %s", r.raw)
	}
	// Adding someone who is a member already changes nothing.
	f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("add", "members", []any{map[string]any{"value": bob}}))).wantStatus(t, 200)
	// Replace the members as a list, with no path.
	r = f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("replace", "", map[string]any{"members": []any{map[string]any{"value": alice}}}))).wantStatus(t, 200)
	if !slices.Equal(members(r), []string{alice}) {
		t.Errorf("after replace: %s", r.raw)
	}
	// PUT replaces name and members.
	r = f.do(t, f.scim, "PUT", "/Groups/engineering-team", map[string]any{"displayName": "Builders", "members": []any{map[string]any{"value": alice}, map[string]any{"value": bob}}}).wantStatus(t, 200)
	if r.str("displayName") != "Builders" || !slices.Equal(members(r), sorted(alice, bob)) {
		t.Errorf("after PUT: %s", r.raw)
	}
	// Without a change nothing is written.
	f.do(t, f.scim, "PUT", "/Groups/engineering-team", map[string]any{"displayName": "Builders", "members": []any{map[string]any{"value": alice}, map[string]any{"value": bob}}}).wantStatus(t, 200)

	f.do(t, f.scim, "DELETE", "/Groups/engineering-team", nil).wantStatus(t, 204)
	f.do(t, f.scim, "GET", "/Groups/engineering-team", nil).wantError(t, 404, "")
	f.do(t, f.scim, "DELETE", "/Groups/engineering-team", nil).wantError(t, 404, "")
	f.do(t, f.scim, "PATCH", "/Groups/engineering-team", patch(op("replace", "displayName", "x"))).wantError(t, 404, "")
	if len(f.roles(t, alice)) != 0 {
		t.Error("a deleted role is taken from its users")
	}
}

func TestGroupList(t *testing.T) {
	f := newFixture(t)
	alice := f.newUser(t, "alice")
	f.group(t, "Alpha", alice)
	f.group(t, "Beta")
	f.group(t, "Gamma Ray")
	list := f.do(t, f.scim, "GET", "/Groups", nil).wantStatus(t, 200)
	// The roles of the fixture are groups too.
	if list.body["totalResults"] != float64(3+3) {
		t.Errorf("list: %s", list.raw)
	}
	one := func(filter string) reply {
		return f.do(t, f.scim, "GET", "/Groups?filter="+url.QueryEscape(filter), nil).wantStatus(t, 200)
	}
	if r := one(`displayName eq "GAMMA ray"`); r.body["totalResults"] != float64(1) || r.body["Resources"].([]any)[0].(map[string]any)["id"] != "gamma-ray" {
		t.Errorf("by name: %s", r.raw)
	}
	if r := one(`id eq "alpha"`); r.body["totalResults"] != float64(1) || len(members(reply{body: r.body["Resources"].([]any)[0].(map[string]any)})) != 1 {
		t.Errorf("by id: %s", r.raw)
	}
	if r := one(`id eq "alpha" and displayName eq "Alpha"`); r.body["totalResults"] != float64(1) {
		t.Errorf("both: %s", r.raw)
	}
	for _, expr := range []string{`displayName eq "nobody"`, `id eq "alpha" and id eq "beta"`, ``} {
		_ = one(expr)
	}
	if r := one(`displayName eq "nobody"`); r.body["totalResults"] != float64(0) {
		t.Errorf("nobody: %s", r.raw)
	}
	page := f.do(t, f.scim, "GET", "/Groups?startIndex=2&count=2", nil).wantStatus(t, 200)
	if len(page.body["Resources"].([]any)) != 2 || page.body["startIndex"] != float64(2) {
		t.Errorf("page: %s", page.raw)
	}
	for _, expr := range []string{`displayName co "a"`, `members.value eq "x"`, `displayName eq "a" or id eq "b"`, `displayName eq 5`, `displayName[x eq 1]`} {
		f.do(t, f.scim, "GET", "/Groups?filter="+url.QueryEscape(expr), nil).wantError(t, 400, "invalidFilter")
	}
	f.do(t, f.scim, "GET", "/Groups/nobody", nil).wantError(t, 404, "")
	f.do(t, f.readonly, "GET", "/Groups", nil).wantStatus(t, 200)
	// Another tenant has its own roles.
	other := f.doAt(t, f.other, "GET", "/t/globex/scim/v2/Groups/alpha", "", nil)
	other.wantError(t, 404, "")
	f.doAt(t, f.other, "GET", "/t/acme/scim/v2/Groups", "", nil).wantError(t, 401, "")
}

func TestGroupCreateRules(t *testing.T) {
	f := newFixture(t)
	f.group(t, "Team A")
	t.Run("the same name", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Groups", map[string]any{"displayName": "team a"}).wantError(t, 409, "uniqueness")
	})
	t.Run("no name, or one that makes no id", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Groups", map[string]any{}).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "POST", "/Groups", map[string]any{"displayName": "!!!"}).wantError(t, 400, "invalidValue")
	})
	t.Run("a member that is not valid or does not exist", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Groups", map[string]any{"displayName": "Team B", "members": []any{map[string]any{"value": "nope"}}}).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "POST", "/Groups", map[string]any{"displayName": "Team B", "members": []any{map[string]any{"value": "11111111-1111-1111-1111-111111111111"}}}).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "GET", "/Groups/team-b", nil).wantError(t, 404, "")
	})
	t.Run("a deleted user is no member", func(t *testing.T) {
		id := f.newUser(t, "gone")
		f.do(t, f.scim, "DELETE", "/Users/"+id, nil).wantStatus(t, 204)
		f.do(t, f.scim, "PATCH", "/Groups/team-a", patch(op("add", "members", []any{map[string]any{"value": id}}))).wantError(t, 400, "invalidValue")
	})
	t.Run("ids are made from the name", func(t *testing.T) {
		for name, want := range map[string]string{"  Ops / On-Call  ": "ops-on-call", "R&D 2": "r-d-2", "x": "x", strings.Repeat("a", 80): strings.Repeat("a", 64)} {
			if got := f.group(t, name).str("id"); got != want {
				t.Errorf("%q: %q, want %q", name, got, want)
			}
		}
	})
	t.Run("a read-only client", func(t *testing.T) {
		f.do(t, f.readonly, "POST", "/Groups", map[string]any{"displayName": "No"}).wantError(t, 403, "")
		f.do(t, f.readonly, "DELETE", "/Groups/team-a", nil).wantError(t, 403, "")
		f.do(t, f.plain, "GET", "/Groups", nil).wantError(t, 403, "")
	})
}

func TestGroupPatchRefusals(t *testing.T) {
	f := newFixture(t)
	f.group(t, "Team")
	apply := func(ops ...map[string]any) reply { return f.do(t, f.scim, "PATCH", "/Groups/team", patch(ops...)) }
	apply(op("replace", "members", "text")).wantError(t, 400, "invalidValue")
	apply(op("replace", "members", []any{map[string]any{"value": 5}})).wantError(t, 400, "invalidValue")
	apply(op("add", "members", []any{map[string]any{"value": "x"}})).wantError(t, 400, "invalidValue")
	apply(op("replace", "displayName", "")).wantError(t, 400, "invalidValue")
	apply(op("remove", "displayName", nil)).wantError(t, 400, "invalidValue")
	apply(op("move", "displayName", "x")).wantError(t, 400, "invalidSyntax")
	apply(op("replace", "members[", "x")).wantError(t, 400, "invalidPath")
	f.do(t, f.scim, "PATCH", "/Groups/team", patch()).wantError(t, 400, "invalidValue")
	// What Tugra does not store is ignored.
	apply(op("replace", "externalId", "g-1")).wantStatus(t, 200)
	// Removing every member, with no value, empties the group.
	alice := f.newUser(t, "alice")
	apply(op("add", "members", []any{map[string]any{"value": alice}})).wantStatus(t, 200)
	r := apply(op("remove", "members", nil)).wantStatus(t, 200)
	if len(members(r)) != 0 || len(f.roles(t, alice)) != 0 {
		t.Errorf("after remove: %s", r.raw)
	}
	// A request to rename that cannot be applied changes no member.
	apply(op("add", "members", []any{map[string]any{"value": alice}}), op("replace", "displayName", "")).wantError(t, 400, "invalidValue")
	if len(f.roles(t, alice)) != 0 {
		t.Error("a PATCH is all or nothing")
	}
}

func TestGroupEscalation(t *testing.T) {
	f := newFixture(t)
	// A role that holds a tugra: permission, which the SCIM client lacks.
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "admins", Name: "Admins", Permissions: []string{"tugra:users:write"}}); err != nil {
		t.Fatal(err)
	}
	admin, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "admin@example.com"}, Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", admin.ID, "admins"); err != nil {
		t.Fatal(err)
	}
	alice := f.newUser(t, "alice")
	f.group(t, "Team", alice)

	t.Run("a role with tugra permissions is out of reach", func(t *testing.T) {
		// It can be read, and nothing of it can be changed.
		f.do(t, f.scim, "GET", "/Groups/admins", nil).wantStatus(t, 200)
		f.do(t, f.scim, "PATCH", "/Groups/admins", patch(op("add", "members", []any{map[string]any{"value": alice}}))).wantError(t, 403, "")
		f.do(t, f.scim, "PATCH", "/Groups/admins", patch(op("replace", "displayName", "Owned"))).wantError(t, 403, "")
		f.do(t, f.scim, "PUT", "/Groups/admins", map[string]any{"displayName": "Admins"}).wantStatus(t, 403)
		f.do(t, f.scim, "DELETE", "/Groups/admins", nil).wantError(t, 403, "")
		if len(f.roles(t, alice)) != 1 {
			t.Errorf("alice holds %v", f.roles(t, alice))
		}
	})
	t.Run("a user with tugra permissions cannot be moved between groups", func(t *testing.T) {
		id := admin.Subject()
		f.do(t, f.scim, "PATCH", "/Groups/team", patch(op("add", "members", []any{map[string]any{"value": id}}))).wantError(t, 403, "")
		f.do(t, f.scim, "POST", "/Groups", map[string]any{"displayName": "Trap", "members": []any{map[string]any{"value": id}}}).wantError(t, 403, "")
		f.do(t, f.scim, "GET", "/Groups/trap", nil).wantError(t, 404, "")
		if roles := f.roles(t, id); !slices.Equal(roles, []string{"admins"}) {
			t.Errorf("the administrator holds %v", roles)
		}
	})
	t.Run("denied events", func(t *testing.T) {
		events, err := audit.List(ctx, f.pool, "acme", 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		denied := 0
		for _, e := range events {
			if e.Outcome == audit.Denied {
				denied++
				if e.Actor.Type != audit.SCIM {
					t.Errorf("actor %+v", e.Actor)
				}
			}
		}
		if denied != 6 {
			t.Errorf("%d denied events, want 6", denied)
		}
	})
}

func TestGroupOwnedByConfiguration(t *testing.T) {
	f := newFixture(t)
	alice := f.newUser(t, "alice")
	f.group(t, "Staff")
	// The configuration file owns the role, as it would after startup.
	if _, err := f.pool.Exec(ctx, `INSERT INTO config_objects (tenant_id, kind, id, state) VALUES ('acme', 'role', 'staff', 'owned')`); err != nil {
		t.Fatal(err)
	}
	// What the file defines cannot change, and who holds the role can, as it
	// can through the management API.
	f.do(t, f.scim, "PATCH", "/Groups/staff", patch(op("replace", "displayName", "Other"))).wantError(t, 400, "mutability")
	f.do(t, f.scim, "PUT", "/Groups/staff", map[string]any{"displayName": "Other"}).wantError(t, 400, "mutability")
	f.do(t, f.scim, "DELETE", "/Groups/staff", nil).wantError(t, 400, "mutability")
	r := f.do(t, f.scim, "PATCH", "/Groups/staff", patch(op("add", "members", []any{map[string]any{"value": alice}}))).wantStatus(t, 200)
	if !slices.Equal(members(r), []string{alice}) || r.str("displayName") != "Staff" {
		t.Errorf("members: %s", r.raw)
	}
}

func TestGroupAuditAndMetrics(t *testing.T) {
	f := newFixture(t)
	alice := f.newUser(t, "alice")
	f.group(t, "Team", alice)
	f.do(t, f.scim, "PATCH", "/Groups/team", patch(op("replace", "displayName", "Crew"), op("remove", "members", nil))).wantStatus(t, 200)
	f.do(t, f.scim, "DELETE", "/Groups/team", nil).wantStatus(t, 204)
	f.do(t, f.scim, "GET", "/Groups/team", nil).wantError(t, 404, "")
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, e := range events {
		seen = append(seen, e.Action)
		raw := e.Target.ID
		for k, v := range e.Details {
			raw += k + stringOf(v)
		}
		if strings.Contains(raw, "Crew") || strings.Contains(raw, "@") {
			t.Errorf("event %s holds a name or an address: %s", e.Action, raw)
		}
	}
	for _, want := range []string{"role.create", "role.update", "role.delete", "user.role_assign", "user.role_remove"} {
		if !slices.Contains(seen, want) {
			t.Errorf("no event %s in %v", want, seen)
		}
	}
	for _, want := range []string{"group/create/success", "group/patch/success", "group/delete/success", "group/get/not_found"} {
		if !f.ops.has(want) {
			t.Errorf("no metric %s in %v", want, f.ops.seen)
		}
	}
}

func TestGroupDiscovery(t *testing.T) {
	f := newFixture(t)
	types := f.do(t, f.scim, "GET", "/ResourceTypes", nil).wantStatus(t, 200)
	if types.body["totalResults"] != float64(2) {
		t.Errorf("types: %s", types.raw)
	}
	f.do(t, f.scim, "GET", "/ResourceTypes/Group", nil).wantStatus(t, 200)
	f.do(t, f.scim, "GET", "/Schemas/"+groupSchema, nil).wantStatus(t, 200)
}
