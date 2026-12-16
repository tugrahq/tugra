package directory

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func backend(t *testing.T, pool *pgxpool.Pool, tenant string) string {
	t.Helper()
	client := Client{ID: "backend", Grants: []string{GrantClientCredentials}}
	if err := CreateClient(ctx, pool, tenant, client); err != nil {
		t.Fatal(err)
	}
	secret := NewSecret()
	if _, err := AddClientSecret(ctx, pool, tenant, "backend", secret); err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestCreateUpdateAndDeleteClient(t *testing.T) {
	pool, _, _ := tenants(t)
	want := Client{ID: "backend", Name: "Backend", ManagementAPI: true,
		Grants: []string{GrantRefreshToken, GrantClientCredentials, GrantRefreshToken}}
	if err := CreateClient(ctx, pool, "acme", want); err != nil {
		t.Fatal(err)
	}
	got, err := GetClient(ctx, pool, "acme", "backend")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Backend" || !got.ManagementAPI || got.Public || got.Disabled || got.TokenAudience() != "backend" ||
		!slices.Equal(got.Grants, []string{GrantClientCredentials, GrantRefreshToken}) {
		t.Errorf("got %+v", got)
	}
	got.Audience, got.Disabled, got.Grants = "https://api.acme.com", true, nil
	if err := UpdateClient(ctx, pool, "acme", got); err != nil {
		t.Fatal(err)
	}
	got, err = GetClient(ctx, pool, "acme", "backend")
	if err != nil || got.TokenAudience() != "https://api.acme.com" || !got.Disabled || len(got.Grants) != 0 {
		t.Errorf("after update: %+v, %v", got, err)
	}
	if err := CreateClient(ctx, pool, "acme", want); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if err := CreateClient(ctx, pool, SystemTenant, want); err != nil {
		t.Errorf("system client: %v", err)
	}
	if err := CreateClient(ctx, pool, "nope", want); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
	if err := DeleteClient(ctx, pool, "acme", "backend"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetClient(ctx, pool, "acme", "backend"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted client: %v", err)
	}
}

func TestClientInput(t *testing.T) {
	pool, _, _ := tenants(t)
	for name, c := range map[string]Client{
		"empty id":                  {},
		"reserved id":               {ID: "tugra"},
		"upper case id":             {ID: "Web"},
		"unknown grant":             {ID: "a", Grants: []string{"password"}},
		"reserved audience":         {ID: "a", Audience: "tugra"},
		"audience with a space":     {ID: "a", Audience: "a b"},
		"long name":                 {ID: "a", Name: strings.Repeat("a", 201)},
		"public client_credentials": {ID: "a", Public: true, Grants: []string{GrantClientCredentials}},
		"public direct sign-in":     {ID: "a", Public: true, Grants: []string{GrantDirectSignIn}},
	} {
		if err := CreateClient(ctx, pool, "acme", c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestClientSecrets(t *testing.T) {
	pool, _, _ := tenants(t)
	first := backend(t, pool, "acme")
	if len(first) < 32 || first == NewSecret() {
		t.Fatalf("weak generated secret %q", first)
	}
	if _, err := AddClientSecret(ctx, pool, "acme", "backend", "too short"); !errors.Is(err, ErrInvalid) {
		t.Errorf("short secret: %v", err)
	}
	second := NewSecret()
	slot, err := AddClientSecret(ctx, pool, "acme", "backend", second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddClientSecret(ctx, pool, "acme", "backend", NewSecret()); !errors.Is(err, ErrTooManySecrets) {
		t.Errorf("third secret: %v", err)
	}
	for _, secret := range []string{first, second} {
		if c, err := AuthenticateClient(ctx, pool, "acme", "backend", secret); err != nil || c.ID != "backend" {
			t.Errorf("authenticate: %+v, %v", c, err)
		}
	}
	if count(t, pool, "SELECT count(*) FROM client_secrets WHERE hash = convert_to('"+first+"', 'UTF8')") != 0 {
		t.Error("secret stored in clear text")
	}
	if err := RemoveClientSecret(ctx, pool, "acme", "backend", slot); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][3]string{
		"removed secret": {"acme", "backend", second},
		"wrong secret":   {"acme", "backend", NewSecret()},
		"empty secret":   {"acme", "backend", ""},
		"unknown client": {"acme", "nope", first},
		"other tenant":   {"globex", "backend", first},
	} {
		if _, err := AuthenticateClient(ctx, pool, c[0], c[1], c[2]); !errors.Is(err, ErrBadCredentials) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := UpdateClient(ctx, pool, "acme", Client{ID: "backend", Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateClient(ctx, pool, "acme", "backend", first); !errors.Is(err, ErrBadCredentials) {
		t.Errorf("disabled client: %v", err)
	}
}

func TestClientRoles(t *testing.T) {
	pool, _, _ := tenants(t)
	secret := backend(t, pool, "acme")
	for range 2 {
		if err := AssignClientRole(ctx, pool, "acme", "backend", "acme-role"); err != nil {
			t.Fatal(err)
		}
	}
	got, err := ClientAccess(ctx, pool, "acme", "backend")
	if err != nil || !slices.Equal(got.Roles, []string{"acme-role"}) || !slices.Equal(got.Permissions, []string{"acme:read"}) {
		t.Errorf("access: %+v, %v", got, err)
	}
	if err := UpdateClient(ctx, pool, "acme", Client{ID: "backend", Public: true}); !errors.Is(err, ErrInvalid) {
		t.Errorf("made public while it has a secret and a role: %v", err)
	}
	if err := RemoveClientRole(ctx, pool, "acme", "backend", "acme-role"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateClient(ctx, pool, "acme", "backend", secret); err != nil {
		t.Errorf("the rejected update changed the client: %v", err)
	}

	if err := CreateClient(ctx, pool, "acme", Client{ID: "mobile", Public: true, Grants: []string{GrantAuthorizationCode}}); err != nil {
		t.Fatal(err)
	}
	if _, err := AddClientSecret(ctx, pool, "acme", "mobile", NewSecret()); !errors.Is(err, ErrInvalid) {
		t.Errorf("secret for a public client: %v", err)
	}
	if err := AssignClientRole(ctx, pool, "acme", "mobile", "acme-role"); !errors.Is(err, ErrInvalid) {
		t.Errorf("role for a public client: %v", err)
	}

	for name, err := range map[string]error{
		"another tenant's role":   AssignClientRole(ctx, pool, "acme", "backend", "globex-role"),
		"another tenant's client": AssignClientRole(ctx, pool, "globex", "backend", "globex-role"),
		"secret across tenants":   RemoveClientSecret(ctx, pool, "globex", "backend", 1),
		"update across tenants":   UpdateClient(ctx, pool, "globex", Client{ID: "backend"}),
		"delete across tenants":   DeleteClient(ctx, pool, "globex", "backend"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
