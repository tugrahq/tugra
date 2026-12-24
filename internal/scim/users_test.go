package scim_test

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

const (
	userSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// entraUser is the body of the first request that Entra ID sends for a user,
// with the attributes that Tugra does not store.
func entraUser(userName, externalID string) map[string]any {
	return map[string]any{
		"schemas":      []string{userSchema, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"},
		"externalId":   externalID,
		"userName":     userName,
		"active":       true,
		"displayName":  "Alice Example",
		"meta":         map[string]any{"resourceType": "User"},
		"name":         map[string]any{"givenName": "Alice", "familyName": "Example"},
		"emails":       []any{map[string]any{"primary": true, "type": "work", "value": userName}},
		"title":        "Engineer",
		"phoneNumbers": []any{map[string]any{"type": "work", "value": "+1 555 0100"}},
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]any{"department": "R&D"},
	}
}

func patch(ops ...map[string]any) map[string]any {
	list := make([]any, len(ops))
	for i, op := range ops {
		list[i] = op
	}
	return map[string]any{"schemas": []string{patchSchema}, "Operations": list}
}

func op(kind, path string, value any) map[string]any {
	o := map[string]any{"op": kind, "value": value}
	if path != "" {
		o["path"] = path
	}
	return o
}

func TestDiscovery(t *testing.T) {
	f := newFixture(t)
	cfg := f.do(t, f.scim, "GET", "/ServiceProviderConfig", nil).wantStatus(t, 200)
	if got := cfg.header.Get("Content-Type"); got != "application/scim+json" {
		t.Errorf("Content-Type %q", got)
	}
	if got := cfg.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	for key, supported := range map[string]bool{"patch": true, "filter": true, "bulk": false, "sort": false, "etag": false, "changePassword": false} {
		if m, _ := cfg.body[key].(map[string]any); m["supported"] != supported {
			t.Errorf("%s.supported = %v, want %v", key, m["supported"], supported)
		}
	}
	if m := cfg.body["filter"].(map[string]any); m["maxResults"] != float64(200) {
		t.Errorf("maxResults %v", m["maxResults"])
	}
	types := f.do(t, f.scim, "GET", "/ResourceTypes", nil).wantStatus(t, 200)
	if types.body["totalResults"] != float64(1) {
		t.Errorf("resource types: %s", types.raw)
	}
	f.do(t, f.scim, "GET", "/ResourceTypes/User", nil).wantStatus(t, 200)
	f.do(t, f.scim, "GET", "/ResourceTypes/Nope", nil).wantError(t, 404, "")
	schemas := f.do(t, f.scim, "GET", "/Schemas", nil).wantStatus(t, 200)
	if !strings.Contains(schemas.raw, userSchema) || strings.Contains(schemas.raw, "phoneNumbers") {
		t.Errorf("schemas: %s", schemas.raw)
	}
	f.do(t, f.scim, "GET", "/Schemas/"+userSchema, nil).wantStatus(t, 200)
	f.do(t, f.scim, "GET", "/Schemas/urn:nope", nil).wantError(t, 404, "")
	f.do(t, f.scim, "GET", "/Nothing", nil).wantError(t, 404, "")
}

func TestAuthentication(t *testing.T) {
	f := newFixture(t)
	body := entraUser("a@example.com", "ext-1")

	t.Run("no token", func(t *testing.T) {
		r := f.do(t, "", "GET", "/Users", nil)
		r.wantError(t, 401, "")
		if r.header.Get("WWW-Authenticate") == "" {
			t.Error("a 401 asks for a token")
		}
	})
	t.Run("not a token", func(t *testing.T) { f.do(t, "abc.def.ghi", "GET", "/Users", nil).wantError(t, 401, "") })
	t.Run("a token of another tenant", func(t *testing.T) {
		// The isolation of tenants: globex holds the permissions in its own
		// tenant, and the keys and the issuer are its own.
		f.do(t, f.other, "GET", "/Users", nil).wantError(t, 401, "")
		f.do(t, f.other, "POST", "/Users", body).wantError(t, 401, "")
		f.doAt(t, f.scim, "GET", "/t/globex/scim/v2/Users", "", nil).wantError(t, 401, "")
	})
	t.Run("a token of the system realm", func(t *testing.T) {
		f.do(t, f.system, "GET", "/Users", nil).wantError(t, 401, "")
		f.doAt(t, f.system, "GET", "/t/system/scim/v2/Users", "", nil).wantError(t, 401, "")
	})
	t.Run("a tenant that does not exist", func(t *testing.T) {
		f.doAt(t, f.scim, "GET", "/t/nobody/scim/v2/Users", "", nil).wantError(t, 401, "")
	})
	t.Run("a management client without the permission", func(t *testing.T) {
		f.do(t, f.plain, "GET", "/Users", nil).wantError(t, 403, "")
		f.do(t, f.plain, "POST", "/Users", body).wantError(t, 403, "")
	})
	t.Run("read is not write", func(t *testing.T) {
		f.do(t, f.readonly, "GET", "/Users", nil).wantStatus(t, 200)
		f.do(t, f.readonly, "POST", "/Users", body).wantError(t, 403, "")
		created := f.create(t, entraUser("b@example.com", "ext-2"))
		id := created.str("id")
		f.do(t, f.readonly, "PUT", "/Users/"+id, body).wantError(t, 403, "")
		f.do(t, f.readonly, "PATCH", "/Users/"+id, patch(op("replace", "active", false))).wantError(t, 403, "")
		f.do(t, f.readonly, "DELETE", "/Users/"+id, nil).wantError(t, 403, "")
		f.do(t, f.readonly, "GET", "/Users/"+id, nil).wantStatus(t, 200)
	})
	t.Run("a permission that was taken away", func(t *testing.T) {
		// The permissions are read when the request comes, not from the token.
		if err := directory.RemoveClientRole(ctx, f.pool, "acme", "readonly", "readonly-role"); err != nil {
			t.Fatal(err)
		}
		f.do(t, f.readonly, "GET", "/Users", nil).wantError(t, 403, "")
	})
}

func TestEntraLifecycle(t *testing.T) {
	f := newFixture(t)
	created := f.create(t, entraUser("alice@example.com", "entra-1"))
	id := created.str("id")
	if created.header.Get("Location") != publicURL+"/t/acme/scim/v2/Users/"+id {
		t.Errorf("Location %q", created.header.Get("Location"))
	}
	if created.str("userName") != "alice@example.com" || created.str("externalId") != "entra-1" || created.body["active"] != true || created.str("displayName") != "Alice Example" {
		t.Errorf("created: %s", created.raw)
	}
	if created.body["name"].(map[string]any)["formatted"] != "Alice Example" {
		t.Errorf("name: %s", created.raw)
	}
	if meta := created.body["meta"].(map[string]any); meta["resourceType"] != "User" || meta["location"] != created.header.Get("Location") || meta["created"] == "" {
		t.Errorf("meta: %s", created.raw)
	}
	u := f.user(t, id)
	if u.State != "invited" || u.Email != "alice@example.com" || u.Username != "" || u.ExternalID != "entra-1" || u.EmailVerified {
		t.Errorf("stored: %+v", u)
	}
	if got := f.invited.emails(); len(got) != 1 || got[0] != "alice@example.com" {
		t.Errorf("invitations: %v", got)
	}

	// Entra looks a user up before it creates one, and by externalId later.
	list := f.do(t, f.scim, "GET", "/Users?filter="+url.QueryEscape(`userName eq "Alice@Example.com"`), nil).wantStatus(t, 200)
	if list.body["totalResults"] != float64(1) || list.body["itemsPerPage"] != float64(1) || list.body["startIndex"] != float64(1) {
		t.Errorf("list: %s", list.raw)
	}
	by := f.do(t, f.scim, "GET", "/Users?filter="+url.QueryEscape(`externalId eq "entra-1"`), nil).wantStatus(t, 200)
	if by.body["totalResults"] != float64(1) {
		t.Errorf("by externalId: %s", by.raw)
	}

	// The attribute changes that Entra sends.
	got := f.do(t, f.scim, "PATCH", "/Users/"+id, patch(
		op("Replace", "displayName", "Alice Changed"),
		op("Add", `emails[type eq "work"].value`, "alice.new@example.com"),
		op("Replace", "name.givenName", "Alicia"),
	))
	got.wantStatus(t, 200)
	// The email address is the user name, which did not change: it wins.
	if u := f.user(t, id); u.Email != "alice@example.com" || u.Name != "Alice Changed" {
		t.Errorf("after the first patch: %+v", u)
	}

	// Deactivation: Entra writes the boolean as text.
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("Replace", "active", "False"))).wantStatus(t, 200)
	if u := f.user(t, id); u.State != "suspended" {
		t.Errorf("state %q", u.State)
	}
	if r := f.do(t, f.scim, "GET", "/Users/"+id, nil).wantStatus(t, 200); r.body["active"] != false {
		t.Errorf("active: %s", r.raw)
	}
	// The user is active again, and has no password: invited again, with a link.
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("Replace", "active", "True"))).wantStatus(t, 200)
	if u := f.user(t, id); u.State != "invited" {
		t.Errorf("state %q", u.State)
	}
	if got := f.invited.emails(); len(got) != 2 {
		t.Errorf("invitations: %v", got)
	}

	f.do(t, f.scim, "DELETE", "/Users/"+id, nil).wantStatus(t, 204)
	f.do(t, f.scim, "GET", "/Users/"+id, nil).wantError(t, 404, "")
	f.do(t, f.scim, "DELETE", "/Users/"+id, nil).wantError(t, 404, "")
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "active", true))).wantError(t, 404, "")
	f.do(t, f.scim, "PUT", "/Users/"+id, entraUser("alice@example.com", "entra-1")).wantError(t, 404, "")
	if u := f.user(t, id); u.State != "deleted" || u.Email != "" || u.ExternalID != "" || u.Name != "" {
		t.Errorf("a deleted user keeps no personal data: %+v", u)
	}
	// The same identifiers can be used again.
	f.create(t, entraUser("alice@example.com", "entra-1"))
}

func TestOktaShapes(t *testing.T) {
	f := newFixture(t)
	created := f.create(t, map[string]any{
		"schemas": []string{userSchema}, "userName": "bob@example.com", "active": true,
		"name":     map[string]any{"givenName": "Bob", "familyName": "Builder", "formatted": "Bob Builder"},
		"emails":   []any{map[string]any{"primary": true, "value": "bob@example.com", "type": "work"}},
		"password": "must-be-ignored-1",
	})
	id := created.str("id")
	if strings.Contains(created.raw, "must-be-ignored") {
		t.Error("a password is not echoed")
	}
	if u := f.user(t, id); u.State != "invited" || u.Name != "Bob Builder" {
		t.Errorf("stored: %+v", u)
	}
	// Okta lists a page of one to test the connection.
	f.do(t, f.scim, "GET", "/Users?startIndex=1&count=1", nil).wantStatus(t, 200)
	// Deactivation without a path.
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "", map[string]any{"active": false}))).wantStatus(t, 200)
	if f.user(t, id).State != "suspended" {
		t.Error("not suspended")
	}
	// PUT is a full replacement.
	r := f.do(t, f.scim, "PUT", "/Users/"+id, map[string]any{
		"schemas": []string{userSchema}, "userName": "bob.b", "active": true, "externalId": "okta-9",
		"name": map[string]any{"formatted": "Robert Builder"}, "emails": []any{map[string]any{"value": "Robert@Example.com", "type": "work", "primary": true}},
	}).wantStatus(t, 200)
	u := f.user(t, id)
	if u.Username != "bob.b" || u.Email != "robert@example.com" || u.Name != "Robert Builder" || u.ExternalID != "okta-9" || u.State != "invited" {
		t.Errorf("after PUT: %+v", u)
	}
	if r.str("userName") != "bob.b" {
		t.Errorf("a user with a username has it as userName: %s", r.raw)
	}
	// The email address of a user with a username is found by it.
	by := f.do(t, f.scim, "GET", "/Users?filter="+url.QueryEscape(`emails.value eq "robert@example.com"`), nil).wantStatus(t, 200)
	if by.body["totalResults"] != float64(1) {
		t.Errorf("by email: %s", by.raw)
	}
	by = f.do(t, f.scim, "GET", "/Users?filter="+url.QueryEscape(`userName eq "bob.b"`), nil).wantStatus(t, 200)
	if by.body["totalResults"] != float64(1) {
		t.Errorf("by username: %s", by.raw)
	}
}

func TestCreateRules(t *testing.T) {
	f := newFixture(t)
	f.create(t, entraUser("one@example.com", "x-1"))
	t.Run("userName in use", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", entraUser("ONE@example.com", "x-2")).wantError(t, 409, "uniqueness")
	})
	t.Run("externalId in use", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", entraUser("two@example.com", "x-1")).wantError(t, 409, "uniqueness")
	})
	t.Run("the same in another tenant", func(t *testing.T) {
		if err := directory.CreateTenant(ctx, f.pool, "initech", "Initech"); err != nil {
			t.Fatal(err)
		}
		if _, err := directory.CreateSCIMUser(ctx, f.pool, "initech", directory.Profile{Email: "one@example.com"}, "x-1", true); err != nil {
			t.Errorf("another tenant has its own identifiers: %v", err)
		}
	})
	t.Run("no userName", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", map[string]any{"schemas": []string{userSchema}}).wantError(t, 400, "invalidValue")
	})
	t.Run("a userName that is not valid", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", map[string]any{"userName": "has space"}).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "POST", "/Users", map[string]any{"userName": "a@b@c"}).wantError(t, 400, "invalidValue")
	})
	t.Run("an externalId that is not valid", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", map[string]any{"userName": "ok@example.com", "externalId": "a\x01b"}).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "POST", "/Users", map[string]any{"userName": "ok@example.com", "externalId": strings.Repeat("x", 256)}).wantError(t, 400, "invalidValue")
	})
	t.Run("a body that is not JSON", func(t *testing.T) {
		f.do(t, f.scim, "POST", "/Users", "{").wantError(t, 400, "invalidSyntax")
		f.do(t, f.scim, "POST", "/Users", `{"userName": 7}`).wantError(t, 400, "invalidSyntax")
		f.doAt(t, f.scim, "POST", "/t/acme/scim/v2/Users", "text/plain", `{"userName":"a@b.c"}`).wantError(t, 400, "invalidSyntax")
	})
	t.Run("application/json is accepted", func(t *testing.T) {
		f.doAt(t, f.scim, "POST", "/t/acme/scim/v2/Users", "application/json; charset=utf-8", `{"userName":"json@example.com"}`).wantStatus(t, 201)
	})
	t.Run("a user name without @ is a username, the email comes from emails", func(t *testing.T) {
		r := f.create(t, map[string]any{"userName": "carol", "emails": []any{
			map[string]any{"value": "second@example.com", "type": "home"}, map[string]any{"value": "carol@example.com", "type": "work"}}})
		u := f.user(t, r.str("id"))
		if u.Username != "carol" || u.Email != "carol@example.com" {
			t.Errorf("stored: %+v", u)
		}
	})
	t.Run("a userName with @ wins over emails", func(t *testing.T) {
		r := f.create(t, map[string]any{"userName": "dave@example.com", "emails": []any{map[string]any{"value": "other@example.com", "primary": true}}})
		if u := f.user(t, r.str("id")); u.Email != "dave@example.com" || u.Username != "" {
			t.Errorf("stored: %+v", u)
		}
	})
	t.Run("a user without an email gets no invitation", func(t *testing.T) {
		before := len(f.invited.emails())
		f.create(t, map[string]any{"userName": "noemail"})
		if len(f.invited.emails()) != before {
			t.Error("an invitation was sent to nobody")
		}
	})
	t.Run("inactive", func(t *testing.T) {
		before := len(f.invited.emails())
		r := f.create(t, map[string]any{"userName": "off@example.com", "active": false})
		if f.user(t, r.str("id")).State != "suspended" || r.body["active"] != false {
			t.Errorf("an inactive user is suspended: %s", r.raw)
		}
		if len(f.invited.emails()) != before {
			t.Error("a suspended user gets no invitation")
		}
	})
}

func TestListFilterAndPages(t *testing.T) {
	f := newFixture(t)
	var ids []string
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		r := f.create(t, map[string]any{"userName": name + "@example.com", "externalId": "e-" + name, "active": name != "e"})
		ids = append(ids, r.str("id"))
	}
	resources := func(r reply) []any {
		list, _ := r.body["Resources"].([]any)
		return list
	}
	t.Run("pages", func(t *testing.T) {
		first := f.do(t, f.scim, "GET", "/Users?count=2", nil).wantStatus(t, 200)
		if first.body["totalResults"] != float64(5) || len(resources(first)) != 2 || first.body["itemsPerPage"] != float64(2) {
			t.Errorf("first page: %s", first.raw)
		}
		third := f.do(t, f.scim, "GET", "/Users?startIndex=5&count=2", nil).wantStatus(t, 200)
		if len(resources(third)) != 1 || third.body["startIndex"] != float64(5) {
			t.Errorf("last page: %s", third.raw)
		}
		// Pages are disjoint and follow the order of creation.
		var seen []string
		for start := 1; start <= 5; start += 2 {
			page := f.do(t, f.scim, "GET", "/Users?count=2&startIndex="+strconv.Itoa(start), nil).wantStatus(t, 200)
			for _, u := range resources(page) {
				seen = append(seen, u.(map[string]any)["id"].(string))
			}
		}
		if strings.Join(seen, ",") != strings.Join(ids, ",") {
			t.Errorf("order %v, want %v", seen, ids)
		}
		none := f.do(t, f.scim, "GET", "/Users?startIndex=99", nil).wantStatus(t, 200)
		if len(resources(none)) != 0 || none.body["totalResults"] != float64(5) {
			t.Errorf("beyond the end: %s", none.raw)
		}
	})
	t.Run("count", func(t *testing.T) {
		zero := f.do(t, f.scim, "GET", "/Users?count=0", nil).wantStatus(t, 200)
		if len(resources(zero)) != 0 || zero.body["totalResults"] != float64(5) {
			t.Errorf("count 0: %s", zero.raw)
		}
		f.do(t, f.scim, "GET", "/Users?count=-3", nil).wantStatus(t, 200)
		f.do(t, f.scim, "GET", "/Users?count=100000", nil).wantStatus(t, 200)
		f.do(t, f.scim, "GET", "/Users?count=x", nil).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "GET", "/Users?startIndex=x", nil).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "GET", "/Users?startIndex=-4", nil).wantStatus(t, 200)
		f.do(t, f.scim, "GET", "/Users?startIndex=99999999999", nil).wantError(t, 400, "invalidValue")
	})
	filter := func(expr string) reply {
		return f.do(t, f.scim, "GET", "/Users?filter="+url.QueryEscape(expr), nil)
	}
	t.Run("filters", func(t *testing.T) {
		for expr, want := range map[string]float64{
			`userName eq "c@example.com"`:                                 1,
			`USERNAME EQ "C@EXAMPLE.COM"`:                                 1,
			`userName eq "nobody@example.com"`:                            0,
			`userName eq "not valid"`:                                     0,
			`externalId eq "e-d"`:                                         1,
			`externalId eq "E-D"`:                                         0,
			`emails.value eq "a@example.com"`:                             1,
			`id eq "` + ids[1] + `"`:                                      1,
			`id eq "nope"`:                                                0,
			`active eq false`:                                             1,
			`active eq true`:                                              4,
			`userName eq "a@example.com" and active eq true`:              1,
			`userName eq "a@example.com" and active eq false`:             0,
			`userName eq "a@example.com" and userName eq "b@example.com"`: 0,
			`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "b@example.com"`: 1,
			``: 5,
		} {
			r := filter(expr).wantStatus(t, 200)
			if r.body["totalResults"] != want {
				t.Errorf("%s: %v users, want %v", expr, r.body["totalResults"], want)
			}
		}
	})
	t.Run("filters that are refused", func(t *testing.T) {
		for _, expr := range []string{
			`userName co "a"`, `userName sw "a"`, `userName pr`, `userName eq "a" or userName eq "b"`, `not (userName eq "a")`,
			`name.givenName eq "a"`, `title eq "x"`, `userName eq 5`, `active eq "yes"`, `userName eq`, `userName`, `((`, `userName eq "unclosed`,
			`urn:other:schema:userName eq "a"`, `emails[type eq "work"]`, strings.Repeat("(", 20) + `userName eq "a"` + strings.Repeat(")", 20),
			`userName eq "` + strings.Repeat("a", 2000) + `"`,
		} {
			filter(expr).wantError(t, 400, "invalidFilter")
		}
	})
	t.Run("a deleted user is not listed", func(t *testing.T) {
		f.do(t, f.scim, "DELETE", "/Users/"+ids[0], nil).wantStatus(t, 204)
		if r := f.do(t, f.scim, "GET", "/Users", nil).wantStatus(t, 200); r.body["totalResults"] != float64(4) {
			t.Errorf("list: %s", r.raw)
		}
		if r := filter(`externalId eq "e-a"`).wantStatus(t, 200); r.body["totalResults"] != float64(0) {
			t.Errorf("by a deleted externalId: %s", r.raw)
		}
	})
	t.Run("another tenant sees none of it", func(t *testing.T) {
		r := f.doAt(t, f.other, "GET", "/t/globex/scim/v2/Users", "", nil).wantStatus(t, 200)
		if r.body["totalResults"] != float64(0) {
			t.Errorf("globex: %s", r.raw)
		}
		f.doAt(t, f.other, "GET", "/t/globex/scim/v2/Users/"+ids[1], "", nil).wantError(t, 404, "")
		f.doAt(t, f.other, "DELETE", "/t/globex/scim/v2/Users/"+ids[1], "", nil).wantError(t, 404, "")
		f.doAt(t, f.other, "PATCH", "/t/globex/scim/v2/Users/"+ids[1], "application/scim+json", patch(op("replace", "active", false))).wantError(t, 404, "")
		if f.user(t, ids[1]).State == "suspended" || f.user(t, ids[1]).State == "deleted" {
			t.Error("a client of another tenant changed a user")
		}
	})
}

func TestPatchPaths(t *testing.T) {
	f := newFixture(t)
	mk := func() (string, directory.User) {
		r := f.create(t, map[string]any{"userName": "eve", "externalId": "ev-" + t.Name() + strconv.Itoa(len(f.invited.emails())), "displayName": "Eve Old",
			"emails": []any{map[string]any{"value": "eve@example.com", "type": "work", "primary": true}}})
		return r.str("id"), f.user(t, r.str("id"))
	}
	id, _ := mk()
	apply := func(ops ...map[string]any) reply {
		t.Helper()
		return f.do(t, f.scim, "PATCH", "/Users/"+id, patch(ops...))
	}
	t.Run("replace userName", func(t *testing.T) {
		apply(op("replace", "userName", "Eve2")).wantStatus(t, 200)
		if u := f.user(t, id); u.Username != "eve2" || u.Email != "eve@example.com" {
			t.Errorf("%+v", u)
		}
	})
	t.Run("replace the work email with a filter", func(t *testing.T) {
		apply(op("replace", `emails[type eq "work"].value`, "Eve.New@Example.com")).wantStatus(t, 200)
		if u := f.user(t, id); u.Email != "eve.new@example.com" {
			t.Errorf("%+v", u)
		}
	})
	t.Run("add a work email where there is none", func(t *testing.T) {
		apply(op("remove", "emails", nil)).wantStatus(t, 200)
		if f.user(t, id).Email != "" {
			t.Error("the email was not removed")
		}
		apply(op("add", `emails[type eq "work"].value`, "eve.back@example.com")).wantStatus(t, 200)
		if f.user(t, id).Email != "eve.back@example.com" {
			t.Error("the email was not added")
		}
	})
	t.Run("add and replace emails as a list", func(t *testing.T) {
		apply(op("replace", "emails", []any{map[string]any{"value": "list@example.com", "type": "work", "primary": true}})).wantStatus(t, 200)
		if f.user(t, id).Email != "list@example.com" {
			t.Error("replace emails")
		}
		apply(op("add", "emails", []any{map[string]any{"value": "ignored@example.com", "type": "home"}})).wantStatus(t, 200)
		if f.user(t, id).Email != "list@example.com" {
			t.Error("the primary one stays")
		}
	})
	t.Run("remove with a filter", func(t *testing.T) {
		apply(op("remove", `emails[type eq "home"]`, nil)).wantStatus(t, 200)
		apply(op("remove", `emails[type eq "work"].value`, nil)).wantStatus(t, 200)
		if f.user(t, id).Email != "" {
			t.Error("the value was not removed")
		}
	})
	t.Run("name", func(t *testing.T) {
		apply(op("replace", "name.formatted", "Eve Formatted")).wantStatus(t, 200)
		if f.user(t, id).Name != "Eve Formatted" {
			t.Errorf("%q", f.user(t, id).Name)
		}
		apply(op("replace", "displayName", "Eve Display")).wantStatus(t, 200)
		if f.user(t, id).Name != "Eve Display" {
			t.Errorf("%q", f.user(t, id).Name)
		}
		apply(op("replace", "name.givenName", "Only")).wantStatus(t, 200)
		if f.user(t, id).Name != "Eve Display" {
			t.Errorf("a given name alone does not replace the name: %q", f.user(t, id).Name)
		}
		apply(op("replace", "name.givenName", "Eve"), op("replace", "name.familyName", "Parts")).wantStatus(t, 200)
		if f.user(t, id).Name != "Eve Parts" {
			t.Errorf("%q", f.user(t, id).Name)
		}
		apply(op("remove", "name", nil), op("remove", "displayName", nil)).wantStatus(t, 200)
		if f.user(t, id).Name != "" {
			t.Errorf("%q", f.user(t, id).Name)
		}
	})
	t.Run("an object without a path, with names in any case and paths as keys", func(t *testing.T) {
		apply(op("add", "", map[string]any{"DisplayName": "Eve Object", "externalid": "obj-1", `emails[type eq "work"].value`: "obj@example.com"})).wantStatus(t, 200)
		if u := f.user(t, id); u.Name != "Eve Object" || u.ExternalID != "obj-1" || u.Email != "obj@example.com" {
			t.Errorf("%+v", u)
		}
	})
	t.Run("the schema URN in front of the path", func(t *testing.T) {
		apply(op("replace", userSchema+":displayName", "Eve Urn")).wantStatus(t, 200)
		if f.user(t, id).Name != "Eve Urn" {
			t.Error("urn path")
		}
	})
	t.Run("remove the externalId", func(t *testing.T) {
		apply(op("remove", "externalId", nil)).wantStatus(t, 200)
		if f.user(t, id).ExternalID != "" {
			t.Error("externalId")
		}
	})
	t.Run("what Tugra does not store is accepted and ignored", func(t *testing.T) {
		apply(op("replace", "title", "Boss"), op("add", "phoneNumbers", []any{map[string]any{"value": "1"}}),
			op("replace", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "R&D"),
			op("replace", "groups", []any{})).wantStatus(t, 200)
	})
	t.Run("operation names in any case", func(t *testing.T) {
		apply(op("REPLACE", "active", false)).wantStatus(t, 200)
		apply(op(" Add ", "active", true)).wantStatus(t, 200)
	})
	t.Run("refused", func(t *testing.T) {
		apply(op("move", "active", true)).wantError(t, 400, "invalidSyntax")
		apply(op("remove", "", nil)).wantError(t, 400, "noTarget")
		apply(op("replace", "", "text")).wantError(t, 400, "invalidValue")
		apply(op("replace", "emails[", "x")).wantError(t, 400, "invalidPath")
		apply(op("replace", "userName[type eq \"a\"]", "x")).wantError(t, 400, "invalidPath")
		apply(op("replace", "emails.value", "x")).wantError(t, 400, "invalidPath")
		apply(op("replace", "emails", "text")).wantError(t, 400, "invalidValue")
		apply(op("replace", "emails", []any{"text"})).wantError(t, 400, "invalidValue")
		apply(op("replace", "name", "text")).wantError(t, 400, "invalidValue")
		apply(op("replace", `emails[type eq "work"]`, []any{map[string]any{"value": "a@b.c"}, map[string]any{"value": "d@e.f"}})).wantError(t, 400, "invalidValue")
		apply(op("replace", `emails[type co "x"].value`, "a@b.c")).wantError(t, 400, "noTarget")
		apply(op("replace", "active", "maybe")).wantError(t, 400, "invalidValue")
		apply(op("replace", "userName", 5)).wantError(t, 400, "invalidValue")
		apply(op("replace", "userName", "")).wantError(t, 400, "invalidValue")
		apply(op("replace", "externalId", "a\x01")).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "PATCH", "/Users/"+id, patch()).wantError(t, 400, "invalidValue")
		f.do(t, f.scim, "PATCH", "/Users/"+id, `{"Operations": [{"op": "replace", "value": "x"`).wantError(t, 400, "invalidSyntax")
		// A refused request changes nothing.
		if f.user(t, id).State == "deleted" {
			t.Error("deleted")
		}
	})
	t.Run("a refused operation among others changes nothing", func(t *testing.T) {
		before := f.user(t, id)
		apply(op("replace", "displayName", "Never Stored"), op("replace", "emails[", "x")).wantError(t, 400, "invalidPath")
		if f.user(t, id).Name != before.Name {
			t.Error("a PATCH is all or nothing")
		}
	})
	t.Run("a conflict", func(t *testing.T) {
		f.create(t, map[string]any{"userName": "taken"})
		apply(op("replace", "userName", "taken")).wantError(t, 409, "uniqueness")
	})
}

func TestEscalationRules(t *testing.T) {
	f := newFixture(t)
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "admins", Permissions: []string{"tugra:users:write"}}); err != nil {
		t.Fatal(err)
	}
	admin, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "admin@example.com", Name: "Admin"}, Password: "a long password"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", admin.ID, "admins"); err != nil {
		t.Fatal(err)
	}
	id := admin.Subject()
	// The client may read an administrator, and may not change one: it would
	// be a way to take over an account that holds permissions the client lacks.
	f.do(t, f.scim, "GET", "/Users/"+id, nil).wantStatus(t, 200)
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "active", false))).wantError(t, 403, "")
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", `emails[type eq "work"].value`, "mallory@example.com"))).wantError(t, 403, "")
	f.do(t, f.scim, "PUT", "/Users/"+id, entraUser("mallory@example.com", "m")).wantError(t, 403, "")
	f.do(t, f.scim, "DELETE", "/Users/"+id, nil).wantError(t, 403, "")
	if u := f.user(t, id); u.State != "active" || u.Email != "admin@example.com" {
		t.Errorf("the administrator was changed: %+v", u)
	}
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, e := range events {
		if e.Outcome == audit.Denied {
			denied++
			if e.Actor.Type != audit.SCIM || e.Actor.ID != "scim" || e.Actor.Realm != "acme" || e.Target.ID != id {
				t.Errorf("denied event: %+v", e)
			}
		}
	}
	if denied != 4 {
		t.Errorf("%d denied events, want 4", denied)
	}
}

func TestUpdateKeepsMetadataAndPassword(t *testing.T) {
	f := newFixture(t)
	u, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{
		Profile:  directory.Profile{Email: "meta@example.com", Name: "Meta", Metadata: map[string]any{"plan": "pro"}},
		Password: "a long password",
	})
	if err != nil {
		t.Fatal(err)
	}
	id := u.Subject()
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "displayName", "Meta Two"), op("replace", "externalId", "m-1"))).wantStatus(t, 200)
	f.do(t, f.scim, "PUT", "/Users/"+id, map[string]any{"userName": "meta@example.com", "displayName": "Meta Three"}).wantStatus(t, 200)
	got := f.user(t, id)
	if got.Metadata["plan"] != "pro" || got.State != "active" || got.Name != "Meta Three" || got.ExternalID != "" {
		t.Errorf("%+v", got)
	}
	// A user who can sign in is active again after a suspension, not invited.
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "active", false))).wantStatus(t, 200)
	before := len(f.invited.emails())
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "active", true))).wantStatus(t, 200)
	if f.user(t, id).State != "active" || len(f.invited.emails()) != before {
		t.Errorf("state %q", f.user(t, id).State)
	}
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "meta@example.com", "a long password", nil); err != nil {
		t.Errorf("the password still works: %v", err)
	}
	// Deactivation ends the sessions: nobody who was signed in stays so.
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "active", false))).wantStatus(t, 200)
	if _, err := directory.AuthenticateUser(ctx, f.pool, "acme", "meta@example.com", "a long password", nil); err == nil {
		t.Error("a suspended user cannot sign in")
	}
}

func TestAuditAndMetrics(t *testing.T) {
	f := newFixture(t)
	r := f.create(t, entraUser("audit@example.com", "audit-1"))
	id := r.str("id")
	f.do(t, f.scim, "PATCH", "/Users/"+id, patch(op("replace", "displayName", "Changed Name"), op("replace", "active", false))).wantStatus(t, 200)
	f.do(t, f.scim, "DELETE", "/Users/"+id, nil).wantStatus(t, 204)
	f.do(t, f.scim, "GET", "/Users/"+id, nil).wantError(t, 404, "")
	f.do(t, f.plain, "GET", "/Users", nil).wantError(t, 403, "")
	f.do(t, "", "GET", "/Users", nil).wantError(t, 401, "")
	f.do(t, f.scim, "POST", "/Users", "{").wantError(t, 400, "invalidSyntax")
	f.do(t, f.scim, "POST", "/Users", entraUser("audit@example.com", "audit-2")).wantStatus(t, 201)
	f.do(t, f.scim, "POST", "/Users", entraUser("audit@example.com", "audit-3")).wantError(t, 409, "uniqueness")
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range events {
		actions = append(actions, e.Action+"/"+e.Outcome)
		if e.Actor.Type != audit.SCIM || e.Actor.ID != "scim" {
			t.Errorf("actor of %s: %+v", e.Action, e.Actor)
		}
		raw := e.Action + e.Target.ID
		for k, v := range e.Details {
			raw += k + stringOf(v)
		}
		for _, secret := range []string{"audit@example.com", "Changed Name", "audit-1", "Alice"} {
			if strings.Contains(raw, secret) {
				t.Errorf("event %s holds personal data %q", e.Action, secret)
			}
		}
	}
	for _, want := range []string{"user.create/success", "user.update/success", "user.state_set/success", "user.delete/success"} {
		found := false
		for _, a := range actions {
			found = found || a == want
		}
		if !found {
			t.Errorf("no event %s in %v", want, actions)
		}
	}
	for _, want := range []string{"user/create/success", "user/patch/success", "user/delete/success", "user/get/not_found", "user/list/denied", "user/create/invalid", "user/create/conflict", "discovery/get/success"} {
		if want == "discovery/get/success" {
			f.do(t, f.scim, "GET", "/ServiceProviderConfig", nil)
		}
		if !f.ops.has(want) {
			t.Errorf("no metric %s in %v", want, f.ops.seen)
		}
	}
}

func stringOf(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case []any:
		var out string
		for _, e := range v {
			out += stringOf(e)
		}
		return out
	}
	return ""
}
