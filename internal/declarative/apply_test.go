package declarative_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	return pool
}

var applyEnv = env(map[string]string{"S1": secret("one"), "S2": secret("two")}, nil)

// base is a file; the cases change it.
const base = `version: 1
tenants:
  - id: acme
    name: Acme
    permissions: [invoice:read, invoice:write]
    roles:
      - id: accountant
        name: Accountant
        permissions: [invoice:read, invoice:write]
    clients:
      - id: backend
        name: Backend
        secret: ${S1}
        grants: [client_credentials]
        roles: [accountant]
`

func apply(t *testing.T, pool *pgxpool.Pool, yaml string) (declarative.Result, error) {
	t.Helper()
	f, err := declarative.Parse([]byte(yaml), applyEnv)
	if err != nil {
		t.Fatal(err)
	}
	return declarative.Apply(context.Background(), pool, f, mailStore(t, pool), idpStore(t, pool), audit.NewRecorder(pool, quiet), quiet)
}

func mustApply(t *testing.T, pool *pgxpool.Pool, yaml string) declarative.Result {
	t.Helper()
	r, err := apply(t, pool, yaml)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func actions(r declarative.Result) []string {
	var out []string
	for _, c := range r.Changes {
		out = append(out, c.Action+" "+c.Kind+" "+c.ID)
	}
	return out
}

func has(r declarative.Result, want string) bool {
	for _, a := range actions(r) {
		if a == want {
			return true
		}
	}
	return false
}

func TestCreatesWhatIsMissingAndChangesNothingTwice(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	r := mustApply(t, pool, base)
	for _, want := range []string{"created tenant acme", "created permission invoice:read", "created role accountant", "created client backend"} {
		if !has(r, want) {
			t.Errorf("%q missing from %v", want, actions(r))
		}
	}
	role, err := directory.RolePermissions(ctx, pool, "acme", "accountant")
	if err != nil || len(role) != 2 {
		t.Fatalf("%v %v", role, err)
	}
	client, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one"))
	if err != nil || client.Name != "Backend" {
		t.Fatalf("%+v %v", client, err)
	}
	if access, err := directory.ClientAccess(ctx, pool, "acme", "backend"); err != nil || len(access.Permissions) != 2 {
		t.Fatalf("%+v %v", access, err)
	}
	if r := mustApply(t, pool, base); len(r.Changes) != 0 {
		t.Errorf("the same file again: %v", actions(r))
	}
}

func TestChangesInTheFileUpdate(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	changed := strings.NewReplacer(
		"name: Acme\n", "name: Acme Inc\n    settings: {refresh_token_idle_ttl: 2h, sso_session_idle_ttl: 1h, sso_session_max_ttl: 3h, token_metadata_claims: [department], invitation_ttl: 2d}\n",
		"name: Accountant", "name: Bookkeeper",
		"permissions: [invoice:read, invoice:write]\n    clients", "permissions: [invoice:read, invoice:write]\n    clients",
		"secret: ${S1}", "secret: ${S2}",
		"grants: [client_credentials]", "grants: [client_credentials, refresh_token]\n        disabled: true",
	).Replace(base)
	r := mustApply(t, pool, changed)
	for _, want := range []string{"updated tenant acme", "updated role accountant", "updated client backend"} {
		if !has(r, want) {
			t.Errorf("%q missing from %v", want, actions(r))
		}
	}
	tenants, _ := directory.GetTenant(ctx, pool, "acme")
	settings, _ := directory.GetSettings(ctx, pool, "acme")
	if tenants.Name != "Acme Inc" || settings.RefreshIdle.Hours() != 2 || settings.SSOIdle.Hours() != 1 || settings.SSOMax.Hours() != 3 || settings.InvitationTTL.Hours() != 48 || !slices.Equal(settings.TokenMetadataClaims, []string{"department"}) {
		t.Errorf("%+v %+v", tenants, settings)
	}
	c, err := directory.GetClient(ctx, pool, "acme", "backend")
	if err != nil || !c.Disabled || len(c.Grants) != 2 {
		t.Errorf("%+v %v", c, err)
	}
	// The secret was replaced, not added.
	if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one")); err == nil {
		t.Error("the old secret still works")
	}
}

func TestAClientBecomesPublicAndConfidentialAgain(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	public := strings.Replace(base, "secret: ${S1}\n        grants: [client_credentials]\n        roles: [accountant]", "public: true\n        grants: [refresh_token]", 1)
	mustApply(t, pool, public)
	if c, err := directory.GetClient(ctx, pool, "acme", "backend"); err != nil || !c.Public {
		t.Fatalf("%+v %v", c, err)
	}
	mustApply(t, pool, base)
	if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one")); err != nil {
		t.Fatal(err)
	}
}

func TestSecretsRotate(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	two := strings.Replace(base, "secret: ${S1}", "secrets:\n          - ${S2}\n          - ${S1}", 1)
	mustApply(t, pool, two)
	for _, s := range []string{"one", "two"} {
		if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	// Another order is the same state.
	if r := mustApply(t, pool, strings.Replace(base, "secret: ${S1}", "secrets:\n          - ${S1}\n          - ${S2}", 1)); len(r.Changes) != 0 {
		t.Errorf("%v", actions(r))
	}
	mustApply(t, pool, strings.Replace(base, "secret: ${S1}", "secret: ${S2}", 1))
	if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one")); err == nil {
		t.Error("the removed secret works")
	}
}

func TestConfigOwnedObjectsAreLockedAgainstTheAPI(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	role := directory.Role{ID: "accountant", Name: "x", Permissions: []string{"invoice:read"}}
	got := map[string]error{
		"update role":       directory.UpdateRole(ctx, pool, "acme", role),
		"delete role":       directory.DeleteRole(ctx, pool, "acme", "accountant"),
		"delete permission": directory.DeletePermission(ctx, pool, "acme", "invoice:read"),
		"update client":     directory.UpdateClient(ctx, pool, "acme", directory.Client{ID: "backend", Name: "x", Grants: []string{}}),
		"delete client":     directory.DeleteClient(ctx, pool, "acme", "backend"),
		"remove role":       directory.RemoveClientRole(ctx, pool, "acme", "backend", "accountant"),
		"remove secret":     directory.RemoveClientSecret(ctx, pool, "acme", "backend", 1),
		"settings":          directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings),
	}
	_, got["add secret"] = directory.AddClientSecret(ctx, pool, "acme", "backend", directory.NewSecret())
	if err := directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "other"}); err != nil {
		t.Fatal(err)
	}
	got["assign role"] = directory.AssignClientRole(ctx, pool, "acme", "backend", "other")
	for name, err := range got {
		if !errors.Is(err, directory.ErrManaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The client still has everything.
	if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one")); err != nil {
		t.Error(err)
	}
}

func TestReferencedObjectsCannotBeDeleted(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	// An API-owned role holds a permission of the file, and an API-owned client holds the role.
	if err := directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "mine", Permissions: []string{"invoice:read"}}); err != nil {
		t.Fatal(err)
	}
	// Nothing owned refers to "mine", so it can go; the permission is held by an owned role.
	if err := directory.DeleteRole(ctx, pool, "acme", "mine"); err != nil {
		t.Errorf("%v", err)
	}
	if err := directory.DeletePermission(ctx, pool, "acme", "invoice:read"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("a permission of an owned role: %v", err)
	}
	// A permission nobody refers to that was added through the API goes.
	if err := directory.CreatePermission(ctx, pool, "acme", "report:read"); err != nil {
		t.Fatal(err)
	}
	if err := directory.DeletePermission(ctx, pool, "acme", "report:read"); err != nil {
		t.Errorf("%v", err)
	}
	// A role that an owned client holds, but that the file does not own.
	pool2 := newPool(t)
	noPerms := strings.Replace(base, "        permissions: [invoice:read, invoice:write]\n    clients", "    clients", 1)
	mustApply(t, pool2, noPerms)
	if err := directory.CreateRole(ctx, pool2, "acme", directory.Role{ID: "mine"}); err != nil {
		t.Fatal(err)
	}
	mustApply(t, pool2, strings.Replace(noPerms, "roles: [accountant]", "roles: [accountant, mine]", 1))
	if err := directory.DeleteRole(ctx, pool2, "acme", "mine"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("a role of an owned client: %v", err)
	}
}

func TestObjectsAddedThroughTheAPIAreLeftAlone(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	if err := directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "viewer", Name: "Viewer"}); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateClient(ctx, pool, "acme", directory.Client{ID: "extra", Name: "Extra", Grants: []string{}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateClient(ctx, pool, "system", directory.Client{ID: "ops", Name: "Ops", Grants: []string{}}); err != nil {
		t.Fatal(err)
	}
	r := mustApply(t, pool, base)
	if len(r.Changes) != 0 {
		t.Errorf("%v", actions(r))
	}
	if _, err := directory.GetClient(ctx, pool, "acme", "extra"); err != nil {
		t.Error(err)
	}
	// And they can be changed through the API.
	if err := directory.UpdateRole(ctx, pool, "acme", directory.Role{ID: "viewer", Name: "V"}); err != nil {
		t.Error(err)
	}
}

func TestIDChangeCreatesAndReleases(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	r := mustApply(t, pool, strings.NewReplacer("- id: accountant", "- id: bookkeeper", "roles: [accountant]", "roles: [bookkeeper]").Replace(base))
	if !has(r, "created role bookkeeper") || !has(r, "released role accountant") {
		t.Errorf("%v", actions(r))
	}
	// Released is not deleted, and now the API may change it.
	if _, err := directory.RolePermissions(ctx, pool, "acme", "accountant"); err != nil {
		t.Fatal(err)
	}
	if err := directory.UpdateRole(ctx, pool, "acme", directory.Role{ID: "accountant", Name: "Old"}); err != nil {
		t.Errorf("a released role: %v", err)
	}
	if err := directory.DeleteRole(ctx, pool, "acme", "accountant"); err != nil {
		t.Errorf("a released role: %v", err)
	}
}

func TestRemovedObjectsAreReleasedNotDeleted(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	r := mustApply(t, pool, "version: 1\n")
	for _, want := range []string{"released tenant acme", "released permission invoice:read", "released role accountant", "released client backend"} {
		if !has(r, want) {
			t.Errorf("%q missing from %v", want, actions(r))
		}
	}
	// A released client keeps working.
	if _, err := directory.AuthenticateClient(ctx, pool, "acme", "backend", secret("one")); err != nil {
		t.Error(err)
	}
	// Releasing twice does nothing more.
	if r := mustApply(t, pool, "version: 1\n"); len(r.Changes) != 0 {
		t.Errorf("%v", actions(r))
	}
}

func TestReleasedAndUnchangedIsClaimedAgain(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	mustApply(t, pool, "version: 1\n")
	r := mustApply(t, pool, base)
	for _, want := range []string{"claimed tenant acme", "claimed role accountant", "claimed client backend"} {
		if !has(r, want) {
			t.Errorf("%q missing from %v", want, actions(r))
		}
	}
	if err := directory.DeleteRole(ctx, pool, "acme", "accountant"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("claimed again but not locked: %v", err)
	}
}

func TestReleasedAndChangedNeedsAdopt(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	mustApply(t, pool, "version: 1\n")
	if err := directory.UpdateRole(ctx, pool, "acme", directory.Role{ID: "accountant", Name: "Changed", Permissions: []string{"invoice:read"}}); err != nil {
		t.Fatal(err)
	}
	_, err := apply(t, pool, base)
	if err == nil || !strings.Contains(err.Error(), "role accountant in acme exists and the file does not own it") || !strings.Contains(err.Error(), "adopt: true") {
		t.Fatalf("%v", err)
	}
	// Nothing was claimed: the failed apply left no trace.
	if err := directory.UpdateRole(ctx, pool, "acme", directory.Role{ID: "accountant", Name: "Changed again"}); err != nil {
		t.Errorf("rolled back: %v", err)
	}
	adopted := strings.Replace(base, "- id: accountant\n", "- id: accountant\n        adopt: true\n", 1)
	r := mustApply(t, pool, adopted)
	if !has(r, "claimed role accountant") {
		t.Errorf("%v", actions(r))
	}
	got, _ := directory.RolePermissions(ctx, pool, "acme", "accountant")
	if len(got) != 2 {
		t.Errorf("the file's permissions are applied: %v", got)
	}
}

func TestAnObjectOfSomebodyElseNeedsAdopt(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	for _, c := range []struct {
		name, setup, yaml string
	}{
		{"tenant", "", "version: 1\ntenants:\n  - id: acme\n    name: New name\n"},
		{"client", "", base},
	} {
		if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil && !errors.Is(err, directory.ErrExists) {
			t.Fatal(err)
		}
		if c.name == "client" {
			if err := directory.CreateClient(ctx, pool, "acme", directory.Client{ID: "backend", Name: "Mine", Grants: []string{}}); err != nil {
				t.Fatal(err)
			}
		}
		_, err := apply(t, pool, c.yaml)
		if err == nil || !strings.Contains(err.Error(), "the file does not own it") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// With adopt on the tenant and the client the file takes over.
	yaml := strings.Replace(strings.Replace(base, "- id: acme\n", "- id: acme\n    adopt: true\n", 1), "- id: backend\n", "- id: backend\n        adopt: true\n", 1)
	mustApply(t, pool, yaml)
	if err := directory.DeleteClient(ctx, pool, "acme", "backend"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("adopted: %v", err)
	}
}

func TestAPermissionRemovedFromARoleIsGone(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	mustApply(t, pool, strings.Replace(base, "permissions: [invoice:read, invoice:write]\n    clients", "permissions: [invoice:read]\n    clients", 1))
	got, _ := directory.RolePermissions(ctx, pool, "acme", "accountant")
	if len(got) != 1 || got[0] != "invoice:read" {
		t.Errorf("%v", got)
	}
	if access, _ := directory.ClientAccess(ctx, pool, "acme", "backend"); len(access.Permissions) != 1 {
		t.Errorf("%+v", access)
	}
}

func TestReferencesMustExist(t *testing.T) {
	pool := newPool(t)
	_, err := apply(t, pool, strings.NewReplacer("roles: [accountant]", "roles: [accountant, ghost]", "permissions: [invoice:read, invoice:write]\n    clients", "permissions: [invoice:read, invoice:write, nothing:here]\n    clients").Replace(base))
	if err == nil || !strings.Contains(err.Error(), `the role "ghost" does not exist`) || !strings.Contains(err.Error(), `the permission "nothing:here" does not exist`) {
		t.Fatalf("%v", err)
	}
	// Nothing was created.
	if _, err := directory.GetTenant(context.Background(), pool, "acme"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("%v", err)
	}
	// An object outside the file is a good reference.
	if err := directory.CreateTenant(context.Background(), pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreatePermission(context.Background(), pool, "acme", "report:read"); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateRole(context.Background(), pool, "acme", directory.Role{ID: "ghost"}); err != nil {
		t.Fatal(err)
	}
	mustApply(t, pool, strings.NewReplacer("- id: acme\n", "- id: acme\n    adopt: true\n", "roles: [accountant]", "roles: [accountant, ghost]", "invoice:write]\n    roles", "invoice:write]\n    roles").Replace(base))
}

func TestSystemClients(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	yaml := "version: 1\nsystem:\n  clients:\n    - id: provisioner\n      secret: ${S1}\n      grants: [client_credentials]\n      management_api: true\n"
	r := mustApply(t, pool, yaml)
	if !has(r, "created client provisioner") {
		t.Errorf("%v", actions(r))
	}
	if c, err := directory.AuthenticateClient(ctx, pool, "system", "provisioner", secret("one")); err != nil || !c.ManagementAPI {
		t.Errorf("%+v %v", c, err)
	}
	if err := directory.DeleteClient(ctx, pool, "system", "provisioner"); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("%v", err)
	}
}

func TestRevision(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	at := func(n string, extra string) string { return "version: 1\nrevision: " + n + "\n" + extra }
	acme := "tenants:\n  - id: acme\n    name: Acme\n"
	if r := mustApply(t, pool, at("5", acme)); r.Skipped || r.Applied != 5 {
		t.Fatalf("%+v", r)
	}
	// Older: skipped, nothing changes.
	r := mustApply(t, pool, at("4", acme+"    roles:\n      - id: late\n"))
	if !r.Skipped || r.Applied != 5 || len(r.Changes) != 0 {
		t.Errorf("%+v", r)
	}
	if _, err := directory.RolePermissions(ctx, pool, "acme", "late"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("an old file was applied: %v", err)
	}
	// The same revision is applied again, a newer one moves it, and a file without one leaves it.
	if r := mustApply(t, pool, at("5", acme+"    roles:\n      - id: same\n")); r.Skipped || !has(r, "created role same") {
		t.Errorf("%+v", r)
	}
	if r := mustApply(t, pool, at("9", acme)); r.Applied != 9 {
		t.Errorf("%+v", r)
	}
	if r := mustApply(t, pool, "version: 1\n"+acme); r.Skipped || r.Applied != 9 {
		t.Errorf("%+v", r)
	}
	if r := mustApply(t, pool, at("8", acme)); !r.Skipped {
		t.Errorf("%+v", r)
	}
}

func TestEventsAreAudited(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	mustApply(t, pool, "version: 1\n")
	events, err := audit.List(ctx, pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if e.Actor.Type != audit.Configuration {
			t.Errorf("%+v", e)
		}
		seen[e.Action+" "+e.Target.Type+" "+e.Target.ID] = true
	}
	for _, want := range []string{"config.create role accountant", "config.create client backend", "config.release client backend", "config.release tenant acme"} {
		if !seen[want] {
			t.Errorf("%q is not in %v", want, seen)
		}
	}
}

func TestReplicasApplyOneAfterTheOther(t *testing.T) {
	pool := newPool(t)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	created := make(chan int, 6)
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := apply(t, pool, base)
			errs <- err
			n := 0
			for _, c := range r.Changes {
				if c.Action == "created" {
					n++
				}
			}
			created <- n
		}()
	}
	wg.Wait()
	close(errs)
	close(created)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	total := 0
	for n := range created {
		total += n
	}
	// 1 tenant, 2 permissions, 1 role, 1 client, created once in all.
	if total != 5 {
		t.Errorf("created %d objects, want 5", total)
	}
}

// A database that fails halfway must make the apply fail, and must not leave a
// half applied file behind.
func TestAFailingDatabaseFailsTheApply(t *testing.T) {
	changed := strings.NewReplacer(
		"name: Acme\n", "name: Acme Inc\n    settings: {refresh_token_idle_ttl: 2h}\n",
		"name: Accountant", "name: Bookkeeper",
		"permissions: [invoice:read, invoice:write]\n    clients", "permissions: [invoice:read]\n    clients",
		"secret: ${S1}", "secret: ${S2}",
	).Replace(base)
	public := strings.Replace(base, "secret: ${S1}\n        grants: [client_credentials]\n        roles: [accountant]", "public: true\n        grants: [refresh_token]", 1)
	fresh := strings.Replace(base, "acme", "other", 2)
	files := []string{base, changed, public, "version: 1\n", fresh}
	for _, table := range []string{"config_state", "config_objects", "permissions", "roles", "role_permissions", "clients", "client_secrets", "client_roles"} {
		t.Run(table, func(t *testing.T) {
			pool := newPool(t)
			mustApply(t, pool, base)
			if _, err := pool.Exec(context.Background(), "ALTER TABLE "+table+" RENAME TO "+table+"_gone"); err != nil {
				t.Fatal(err)
			}
			failed := 0
			for _, yaml := range files {
				if _, err := apply(t, pool, yaml); err != nil {
					failed++
				}
			}
			if failed == 0 {
				t.Errorf("no apply failed without %s", table)
			}
		})
	}
}

const openidBase = `version: 1
tenants:
  - id: acme
    clients:
      - id: backend
        secret: ${S1}
        grants: [client_credentials]
      - id: spa
        public: true
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://b.example/cb]
        scopes: [openid, offline_access]
      - id: portal
        secret: ${S2}
        grants: [authorization_code]
        redirect_uris: [https://portal.example/cb]
        login_url: https://login.example/start
        login_client: backend
`

func TestOpenIDSettingsAreApplied(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	r := mustApply(t, pool, openidBase)
	if !has(r, "created client spa") || !has(r, "created client portal") {
		t.Fatalf("%v", actions(r))
	}
	spa, err := directory.GetClient(ctx, pool, "acme", "spa")
	if err != nil || len(spa.RedirectURIs) != 1 || len(spa.Scopes) != 2 || !spa.RequiresPKCE() {
		t.Errorf("%+v %v", spa, err)
	}
	portal, err := directory.GetClient(ctx, pool, "acme", "portal")
	if err != nil || portal.LoginURL != "https://login.example/start" || portal.LoginClient != "backend" {
		t.Errorf("%+v %v", portal, err)
	}
	if r := mustApply(t, pool, openidBase); len(r.Changes) != 0 {
		t.Errorf("applying the same file again changed %v", actions(r))
	}
	// Each setting is part of what the file owns: a change is an update, and so is removing one.
	for name, edit := range map[string][2]string{
		"redirect uri":    {"redirect_uris: [https://b.example/cb]", "redirect_uris: [https://b.example/other]"},
		"scopes":          {"scopes: [openid, offline_access]", "scopes: [openid]"},
		"login url":       {"login_url: https://login.example/start", "login_url: https://login.example/other"},
		"login url gone":  {"        login_url: https://login.example/start\n        login_client: backend\n", ""},
		"post logout add": {"scopes: [openid, offline_access]", "scopes: [openid, offline_access]\n        post_logout_redirect_uris: [https://b.example/]"},
	} {
		changed := strings.Replace(openidBase, edit[0], edit[1], 1)
		if r := mustApply(t, pool, changed); !has(r, "updated client spa") && !has(r, "updated client portal") {
			t.Errorf("%s: %v", name, actions(r))
		}
		mustApply(t, pool, openidBase)
	}
	// The API cannot change a client of the file.
	if err := directory.UpdateClient(ctx, pool, "acme", spa); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("%v", err)
	}
}

func TestLoginClientOfTheFile(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	onlyPortal := `version: 1
tenants:
  - id: acme
    clients:
      - id: portal
        secret: ${S2}
        grants: [authorization_code]
        login_url: https://login.example/start
        login_client: backend
`
	if _, err := apply(t, pool, onlyPortal); err == nil || !strings.Contains(err.Error(), `the login client "backend" does not exist`) {
		t.Fatalf("a missing login client: %v", err)
	}
	if _, err := directory.GetClient(ctx, pool, "acme", "portal"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("a file that cannot be applied changed something: %v", err)
	}
	// A login client that exists, made through the API, is fine; a public one is not.
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateClient(ctx, pool, "acme", directory.Client{ID: "backend", Public: true, Grants: []string{directory.GrantAuthorizationCode}}); err != nil {
		t.Fatal(err)
	}
	onlyPortal = strings.Replace(onlyPortal, "  - id: acme\n", "  - id: acme\n    adopt: true\n", 1)
	if _, err := apply(t, pool, onlyPortal); err == nil || !strings.Contains(err.Error(), "is a public client") {
		t.Fatalf("a public login client: %v", err)
	}
	if err := directory.DeleteClient(ctx, pool, "acme", "backend"); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateClient(ctx, pool, "acme", directory.Client{ID: "backend", Grants: []string{directory.GrantClientCredentials}}); err != nil {
		t.Fatal(err)
	}
	mustApply(t, pool, onlyPortal)
}

func TestApplyBranding(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	branded := strings.Replace(base, "name: Acme\n", "name: Acme\n    settings: {page_title: Acme Inc, logo: '"+logo+"'}\n", 1)
	if r := mustApply(t, pool, branded); !has(r, "updated tenant acme") {
		t.Errorf("%+v", r)
	}
	if b, err := directory.GetBranding(ctx, pool, "acme"); err != nil || b.PageTitle != "Acme Inc" || b.Logo != logo {
		t.Errorf("%+v %v", b, err)
	}
	// Leaving them out removes them.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") {
		t.Errorf("%+v", r)
	}
	if b, err := directory.GetBranding(ctx, pool, "acme"); err != nil || b != (directory.Branding{DefaultLocale: i18n.Default}) {
		t.Errorf("%+v %v", b, err)
	}
}

func tenantPolicy(t *testing.T, pool *pgxpool.Pool, tenant string) directory.MFAPolicy {
	t.Helper()
	p, err := directory.GetMFAPolicy(context.Background(), pool, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMFAPolicyOfATenantIsAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	required := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      mfa: required\n", 1)
	r := mustApply(t, pool, required)
	if !has(r, "created tenant acme") || tenantPolicy(t, pool, "acme") != directory.MFARequired {
		t.Fatalf("%v %q", actions(r), tenantPolicy(t, pool, "acme"))
	}
	if again := mustApply(t, pool, required); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	// The API cannot change it, with or without a value.
	for _, mfa := range []directory.MFAPolicy{directory.MFAOff, ""} {
		s := directory.DefaultSettings
		s.MFA = mfa
		if err := directory.UpdateSettings(ctx, pool, "acme", s); !errors.Is(err, directory.ErrManaged) {
			t.Errorf("%q: %v", mfa, err)
		}
	}
	if tenantPolicy(t, pool, "acme") != directory.MFARequired {
		t.Error("the policy changed")
	}
	// Another value in the file is a change.
	if r := mustApply(t, pool, strings.Replace(required, "required", "optional", 1)); !has(r, "updated tenant acme") || tenantPolicy(t, pool, "acme") != directory.MFAOptional {
		t.Errorf("%v %q", actions(r), tenantPolicy(t, pool, "acme"))
	}
	// A setting that the file leaves out has the default, which is off.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || tenantPolicy(t, pool, "acme") != directory.MFAOff {
		t.Errorf("%v %q", actions(r), tenantPolicy(t, pool, "acme"))
	}
}

func TestMFAPolicyChangedBehindTheFileNeedsAdopt(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mustApply(t, pool, base)
	// The tenant leaves the file, an administrator turns MFA on, the tenant comes back.
	mustApply(t, pool, "version: 1\n")
	s := directory.DefaultSettings
	s.MFA = directory.MFARequired
	if err := directory.UpdateSettings(ctx, pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if _, err := apply(t, pool, base); err == nil || !strings.Contains(err.Error(), "adopt") {
		t.Fatalf("%v", err)
	}
	if tenantPolicy(t, pool, "acme") != directory.MFARequired {
		t.Error("the policy changed")
	}
}

func TestMFAPolicyOfTheSystemRealm(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	// No block: the realm is not owned, and the API sets the policy.
	mustApply(t, pool, base)
	s := directory.DefaultSettings
	s.MFA = directory.MFAOptional
	if err := directory.UpdateSettings(ctx, pool, directory.SystemTenant, s); err != nil {
		t.Fatal(err)
	}
	if r := mustApply(t, pool, base); len(r.Changes) != 0 || tenantPolicy(t, pool, "system") != directory.MFAOptional {
		t.Errorf("a file without a block leaves the realm alone: %v %q", actions(r), tenantPolicy(t, pool, "system"))
	}

	// A block replaces the settings and locks them.
	withBlock := "version: 1\nsystem:\n  settings:\n    mfa: required\n"
	r := mustApply(t, pool, withBlock+strings.TrimPrefix(base, "version: 1\n"))
	if !has(r, "claimed settings system") || tenantPolicy(t, pool, "system") != directory.MFARequired {
		t.Fatalf("%v %q", actions(r), tenantPolicy(t, pool, "system"))
	}
	if again := mustApply(t, pool, withBlock+strings.TrimPrefix(base, "version: 1\n")); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	if err := directory.UpdateSettings(ctx, pool, directory.SystemTenant, directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("the API changes the system settings: %v", err)
	}
	// The settings of a tenant are not locked by the block of the system.
	if err := directory.UpdateSettings(ctx, pool, "globex", directory.DefaultSettings); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("%v", err)
	}
	if r := mustApply(t, pool, strings.Replace(withBlock, "required", "off", 1)); !has(r, "updated settings system") || tenantPolicy(t, pool, "system") != directory.MFAOff {
		t.Errorf("%v %q", actions(r), tenantPolicy(t, pool, "system"))
	}

	// The block leaves the file: the value stays and the API may change it.
	if r := mustApply(t, pool, strings.Replace(withBlock, "off", "required", 1)); !has(r, "updated settings system") {
		t.Fatalf("%v", actions(r))
	}
	r = mustApply(t, pool, base)
	if !has(r, "released settings system") || tenantPolicy(t, pool, "system") != directory.MFARequired {
		t.Fatalf("%v %q", actions(r), tenantPolicy(t, pool, "system"))
	}
	s.MFA = directory.MFAOff
	if err := directory.UpdateSettings(ctx, pool, directory.SystemTenant, s); err != nil {
		t.Errorf("after the release: %v", err)
	}
}

func TestSecurityNoticesOfATenantAreAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	on := func() bool {
		t.Helper()
		v, err := directory.SecurityNoticesOn(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	off := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      security_notices: off\n", 1)
	if r := mustApply(t, pool, off); !has(r, "created tenant acme") || on() {
		t.Fatalf("%v %v", actions(r), on())
	}
	if again := mustApply(t, pool, off); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	// The API cannot change it.
	s := directory.DefaultSettings
	if err := directory.UpdateSettings(ctx, pool, "acme", s); !errors.Is(err, directory.ErrManaged) || on() {
		t.Errorf("%v %v", err, on())
	}
	// A setting that the file leaves out is on.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || !on() {
		t.Errorf("%v %v", actions(r), on())
	}
}

func TestAccountPageOfATenantIsAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	on := func() bool {
		t.Helper()
		v, err := directory.AccountPageEnabled(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	off := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      account_page: off\n", 1)
	if r := mustApply(t, pool, off); !has(r, "created tenant acme") || on() {
		t.Fatalf("%v %v", actions(r), on())
	}
	if again := mustApply(t, pool, off); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	if err := directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) || on() {
		t.Errorf("%v %v", err, on())
	}
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || !on() {
		t.Errorf("%v %v", actions(r), on())
	}
}

func TestTokenClaimsOfATenantAreAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	rolesOnly := func() bool {
		t.Helper()
		s, err := directory.GetSessionSettings(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return s.RolesOnly()
	}
	only := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      token_claims: roles_only\n", 1)
	if r := mustApply(t, pool, only); !has(r, "created tenant acme") || !rolesOnly() {
		t.Fatalf("%v %v", actions(r), rolesOnly())
	}
	if again := mustApply(t, pool, only); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	if err := directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) || !rolesOnly() {
		t.Errorf("%v %v", err, rolesOnly())
	}
	// A key that the file leaves out is the default.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || rolesOnly() {
		t.Errorf("%v %v", actions(r), rolesOnly())
	}
}

func TestBackchannelLogoutOfTheFile(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	file := func(extra string) string {
		return `version: 1
tenants:
  - id: acme
    clients:
      - id: web
        secret: ${S1}
        grants: [authorization_code]
        redirect_uris: [https://web.example/cb]
` + extra
	}
	with := file("        backchannel_logout_uri: https://web.example/backchannel\n        backchannel_logout_session_required: true\n")
	if r := mustApply(t, pool, with); !has(r, "created client web") {
		t.Fatalf("%v", actions(r))
	}
	got, err := directory.GetClient(ctx, pool, "acme", "web")
	if err != nil || got.BackchannelLogoutURI != "https://web.example/backchannel" || !got.BackchannelLogoutSessionRequired {
		t.Errorf("%+v %v", got, err)
	}
	if r := mustApply(t, pool, with); len(r.Changes) != 0 {
		t.Errorf("the same file changed %v", actions(r))
	}
	// A change, and its removal, are updates of what the file owns.
	for name, changed := range map[string]string{
		"another address": strings.Replace(with, "/backchannel", "/other", 1),
		"flag off":        strings.Replace(with, "session_required: true", "session_required: false", 1),
		"removed":         file(""),
	} {
		if r := mustApply(t, pool, changed); !has(r, "updated client web") {
			t.Errorf("%s: %v", name, actions(r))
		}
		mustApply(t, pool, with)
	}
	// The API cannot change it.
	if err := directory.UpdateClient(ctx, pool, "acme", got); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("%v", err)
	}
	// A file that Parse accepts is checked against the rule for outgoing requests
	// when it is applied, and nothing is written for a refused address.
	bad := file("        backchannel_logout_uri: http://127.0.0.1:9000/out\n")
	bad = strings.Replace(bad, "id: web", "id: loopback", 1)
	if _, err := apply(t, pool, bad); err == nil || !strings.Contains(err.Error(), "not allowed for outgoing requests") {
		t.Fatalf("plain http to loopback: %v", err)
	}
	if _, err := directory.GetClient(ctx, pool, "acme", "loopback"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("a refused address changed something: %v", err)
	}
	f, err := declarative.Parse([]byte(bad), applyEnv)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := egress.ParsePolicy(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarative.Apply(ctx, pool, f, mailStore(t, pool), idpStore(t, pool), nil, quiet, declarative.WithOutbound(policy)); err != nil {
		t.Errorf("the operator allows loopback: %v", err)
	}
	// Parse refuses what is wrong whatever the policy says.
	for name, line := range map[string]string{
		"fragment": "https://web.example/out#x", "user info": "https://u:p@web.example/out", "ftp": "ftp://web.example/out",
	} {
		if _, err := declarative.Parse([]byte(file("        backchannel_logout_uri: "+line+"\n")), applyEnv); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	if _, err := declarative.Parse([]byte(file("        backchannel_logout_session_required: true\n")), applyEnv); err == nil {
		t.Error("the flag without an address parsed")
	}
}

func TestPersonalTokenSettingsAreAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	read := func() directory.Settings {
		t.Helper()
		s, err := directory.GetSessionSettings(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	on := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      personal_access_tokens: on\n      personal_access_token_max_days: 0\n      personal_access_token_password_change: keep\n", 1)
	if r := mustApply(t, pool, on); !has(r, "created tenant acme") {
		t.Fatalf("%v", actions(r))
	}
	if s := read(); s.PersonalTokens != directory.PersonalTokensOn || s.PersonalTokenMaxDays == nil || *s.PersonalTokenMaxDays != 0 || s.PersonalTokenPasswordChange != directory.PersonalTokenKeep {
		t.Errorf("%+v", s)
	}
	if again := mustApply(t, pool, on); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	if err := directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("%v", err)
	}
	// Leaving them out is the default, and a change of a value is a change.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || read().PersonalTokens != directory.PersonalTokensOff || *read().PersonalTokenMaxDays != directory.DefaultPersonalTokenMaxDays {
		t.Errorf("%v %+v", actions(r), read())
	}
	days := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      personal_access_token_max_days: 30\n", 1)
	if r := mustApply(t, pool, days); !has(r, "updated tenant acme") || *read().PersonalTokenMaxDays != 30 {
		t.Errorf("%v", actions(r))
	}
}

func TestSuspiciousSignInOfATenantIsAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	mode := func() directory.SuspiciousSignInPolicy {
		t.Helper()
		v, err := directory.GetSuspiciousSignIn(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	on := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      suspicious_sign_in: step_up\n", 1)
	if r := mustApply(t, pool, on); !has(r, "created tenant acme") || mode() != directory.SuspiciousStepUp {
		t.Fatalf("%v %v", actions(r), mode())
	}
	if err := directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) || mode() != directory.SuspiciousStepUp {
		t.Errorf("%v %v", err, mode())
	}
	// A setting that the file leaves out is off.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || mode() != directory.SuspiciousOff {
		t.Errorf("%v %v", actions(r), mode())
	}
}

func TestSCIMEmailVerifiedSettingIsAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	read := func() directory.SCIMEmailVerifiedPolicy {
		t.Helper()
		s, err := directory.GetSessionSettings(ctx, pool, "acme")
		if err != nil {
			t.Fatal(err)
		}
		return s.SCIMEmailVerified
	}
	on := strings.Replace(base, "    name: Acme\n", "    name: Acme\n    settings:\n      scim_email_verified: on\n", 1)
	if r := mustApply(t, pool, on); !has(r, "created tenant acme") || read() != directory.SCIMEmailVerifiedOn {
		t.Fatalf("%v %q", actions(r), read())
	}
	if again := mustApply(t, pool, on); len(again.Changes) != 0 {
		t.Errorf("a second apply: %v", actions(again))
	}
	if err := directory.UpdateSettings(ctx, pool, "acme", directory.DefaultSettings); !errors.Is(err, directory.ErrManaged) {
		t.Errorf("%v", err)
	}
	// Leaving it out is off.
	if r := mustApply(t, pool, base); !has(r, "updated tenant acme") || read() != directory.SCIMEmailVerifiedOff {
		t.Errorf("%v %q", actions(r), read())
	}
}

func TestApplyTheDefaultLanguage(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	file := func(settings string) string {
		return "version: 1\ntenants:\n  - id: acme\n    settings:\n      " + settings + "\n"
	}
	if _, err := declarative.Parse([]byte(file("default_locale: xx")), applyEnv); err == nil || !strings.Contains(err.Error(), "default_locale is one of "+strings.Join(i18n.Supported(), ", ")) {
		t.Fatalf("a language without a catalog: %v", err)
	}
	mustApply(t, pool, file("default_locale: tr"))
	if b, err := directory.GetBranding(ctx, pool, "acme"); err != nil || b.DefaultLocale != "tr" {
		t.Errorf("%+v %v", b, err)
	}
}

func TestRequireConsentOfTheFile(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	file := func(extra string) string {
		return `version: 1
tenants:
  - id: acme
    clients:
      - id: web
        secret: ${S1}
        grants: [authorization_code]
        redirect_uris: [https://web.example/cb]
` + extra
	}
	with := file("        require_consent: true\n")
	if r := mustApply(t, pool, with); !has(r, "created client web") {
		t.Fatalf("%v", actions(r))
	}
	if got, err := directory.GetClient(ctx, pool, "acme", "web"); err != nil || !got.RequireConsent {
		t.Errorf("%+v %v", got, err)
	}
	if r := mustApply(t, pool, with); len(r.Changes) != 0 {
		t.Errorf("the same file changed %v", actions(r))
	}
	if r := mustApply(t, pool, file("")); !has(r, "updated client web") {
		t.Errorf("%v", actions(r))
	}
	if got, err := directory.GetClient(ctx, pool, "acme", "web"); err != nil || got.RequireConsent {
		t.Errorf("%+v %v", got, err)
	}
}
