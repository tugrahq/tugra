package directory

import (
	"errors"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/password"
)

func matches(t *testing.T, hash, secret string) bool {
	t.Helper()
	ok, err := password.Verify(ctx, hash, secret)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestCreateAndGetUser(t *testing.T) {
	pool := database(t)
	for _, id := range []string{"acme", "globex"} {
		if err := CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	input := NewUser{
		Profile:  Profile{Email: "Ada@Acme.com", Username: "Ada", Name: " Ada Lovelace ", Metadata: map[string]any{"department": "finance"}},
		Password: "long enough",
	}
	u, err := CreateUser(ctx, pool, "acme", input)
	if err != nil {
		t.Fatal(err)
	}
	got, err := GetUser(ctx, pool, "acme", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "ada@acme.com" || got.Username != "ada" || got.Name != "Ada Lovelace" || got.State != "active" || got.Metadata["department"] != "finance" {
		t.Errorf("got %+v", got)
	}
	var hash string
	if err := pool.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = $1", u.ID).Scan(&hash); err != nil || !matches(t, hash, "long enough") {
		t.Errorf("password not stored as a hash: %v", err)
	}

	invited, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Email: "new@acme.com"}})
	if err != nil || invited.State != "invited" {
		t.Errorf("without a password: state %q, %v", invited.State, err)
	}
	if _, err := CreateUser(ctx, pool, "globex", input); err != nil {
		t.Errorf("same identifiers in another tenant: %v", err)
	}
	for name, p := range map[string]Profile{"email": {Email: "ADA@acme.com"}, "username": {Username: "ada"}} {
		if _, err := CreateUser(ctx, pool, "acme", NewUser{Profile: p}); !errors.Is(err, ErrIdentifierTaken) {
			t.Errorf("duplicate %s: %v", name, err)
		}
	}
	if _, err := GetUser(ctx, pool, "globex", u.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("read through another tenant: %v", err)
	}
	if _, err := CreateUser(ctx, pool, "nope", input); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
}

func TestCreateUserRejectsInvalidInput(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		tenant string
		user   NewUser
	}{
		"no identifier":      {"acme", NewUser{}},
		"bad email":          {"acme", NewUser{Profile: Profile{Email: "nope"}}},
		"username with @":    {"acme", NewUser{Profile: Profile{Username: "a@b"}}},
		"short password":     {"acme", NewUser{Profile: Profile{Username: "a"}, Password: "1234567"}},
		"huge password":      {"acme", NewUser{Profile: Profile{Username: "a"}, Password: strings.Repeat("a", 1025)}},
		"short admin secret": {SystemTenant, NewUser{Profile: Profile{Username: "a"}, Password: "12345678901"}},
		"long name":          {"acme", NewUser{Profile: Profile{Username: "a", Name: strings.Repeat("a", 201)}}},
		"huge metadata":      {"acme", NewUser{Profile: Profile{Username: "a", Metadata: map[string]any{"k": strings.Repeat("a", 17000)}}}},
	} {
		if _, err := CreateUser(ctx, pool, c.tenant, c.user); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if count(t, pool, "SELECT count(*) FROM users") != 0 {
		t.Error("a rejected user was stored")
	}
}

func TestUpdateUser(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	u, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Email: "a@acme.com", Metadata: map[string]any{"x": "y"}}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{Username: "Renamed", Name: "N"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "" || got.Username != "renamed" || got.Name != "N" || len(got.Metadata) != 0 {
		t.Errorf("profile not replaced: %+v", got)
	}
	if _, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("removing every identifier: %v", err)
	}
}

func TestDeletingAUserRemovesPersonalData(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	input := NewUser{Profile: Profile{Email: "a@acme.com", Username: "a", Name: "A", Metadata: map[string]any{"x": "y"}}, Password: "long enough"}
	u, err := CreateUser(ctx, pool, "acme", input)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, pool, "acme", u.ID, "deleted"); err != nil {
		t.Fatal(err)
	}
	left := count(t, pool, `SELECT count(*) FROM users WHERE state = 'deleted' AND email IS NULL
		AND username IS NULL AND password_hash IS NULL AND name = '' AND metadata = '{}'`)
	if left != 1 {
		t.Fatal("personal data remains, or the row is gone")
	}
	again, err := CreateUser(ctx, pool, "acme", input)
	if err != nil || again.ID == u.ID {
		t.Fatalf("identifiers not freed, or id reused: %v", err)
	}
	if err := SetState(ctx, pool, "acme", u.ID, "active"); err == nil {
		t.Error("a deleted user was revived")
	}
	if _, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{Username: "back"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deleted user was edited: %v", err)
	}
	if err := SetState(ctx, pool, "acme", again.ID, "nonsense"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown state: %v", err)
	}
}
