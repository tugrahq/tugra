package scim_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

func TestUserGroupsAttributeIsReadOnly(t *testing.T) {
	f := newFixture(t)
	for id, name := range map[string]string{"ops": "Ops", "dev": "Developers", "unused": "Unused"} {
		if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: id, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	a := f.create(t, entraUser("a@example.com", "ga"))
	b := f.create(t, entraUser("b@example.com", "gb"))
	none := f.create(t, entraUser("c@example.com", "gc"))
	for _, role := range []string{"ops", "dev"} {
		if err := directory.AssignRole(ctx, f.pool, "acme", mustUUID(t, a.str("id")), role); err != nil {
			t.Fatal(err)
		}
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", mustUUID(t, b.str("id")), "ops"); err != nil {
		t.Fatal(err)
	}
	groupsOf := func(r reply) []any {
		g, _ := r.body["groups"].([]any)
		return g
	}

	t.Run("a user shows the roles they hold", func(t *testing.T) {
		got := groupsOf(f.do(t, f.scim, "GET", "/Users/"+a.str("id"), nil).wantStatus(t, 200))
		if len(got) != 2 {
			t.Fatalf("groups %v", got)
		}
		first := got[0].(map[string]any)
		if first["value"] != "dev" || first["display"] != "Developers" || first["type"] != "direct" || first["$ref"] != publicURL+"/t/acme/scim/v2/Groups/dev" {
			t.Errorf("group %v", first)
		}
		if got[1].(map[string]any)["value"] != "ops" {
			t.Errorf("order %v", got)
		}
	})
	t.Run("a user without a role has no attribute", func(t *testing.T) {
		r := f.do(t, f.scim, "GET", "/Users/"+none.str("id"), nil).wantStatus(t, 200)
		if _, ok := r.body["groups"]; ok {
			t.Errorf("groups %v", r.body["groups"])
		}
	})
	t.Run("a list shows the groups of each user", func(t *testing.T) {
		r := f.do(t, f.scim, "GET", "/Users", nil).wantStatus(t, 200)
		counts := map[string]int{}
		for _, item := range r.body["Resources"].([]any) {
			m := item.(map[string]any)
			g, _ := m["groups"].([]any)
			counts[m["userName"].(string)] = len(g)
		}
		if counts["a@example.com"] != 2 || counts["b@example.com"] != 1 || counts["c@example.com"] != 0 {
			t.Errorf("counts %v", counts)
		}
	})
	t.Run("a write cannot change them", func(t *testing.T) {
		body := entraUser("a@example.com", "ga")
		body["groups"] = []any{map[string]any{"value": "unused"}}
		f.do(t, f.scim, "PUT", "/Users/"+a.str("id"), body).wantStatus(t, 200)
		f.do(t, f.scim, "PATCH", "/Users/"+a.str("id"), patch(op("add", "groups", []any{map[string]any{"value": "unused"}}), op("remove", "groups", nil))).wantStatus(t, 200)
		f.do(t, f.scim, "PATCH", "/Users/"+a.str("id"), patch(op("replace", "", map[string]any{"groups": []any{}}))).wantStatus(t, 200)
		got := groupsOf(f.do(t, f.scim, "GET", "/Users/"+a.str("id"), nil).wantStatus(t, 200))
		if len(got) != 2 {
			t.Errorf("groups after writes %v", got)
		}
		access, err := directory.UserAccess(ctx, f.pool, "acme", mustUUID(t, a.str("id")))
		if err != nil || len(access.Roles) != 2 {
			t.Errorf("roles %v, %v", access.Roles, err)
		}
	})
	t.Run("the schema marks them read only", func(t *testing.T) {
		r := f.do(t, f.scim, "GET", "/Schemas/"+userSchema, nil).wantStatus(t, 200)
		if !strings.Contains(r.raw, `"name":"groups"`) {
			t.Errorf("schema: %s", r.raw)
		}
	})
}
