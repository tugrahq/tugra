package directory

import (
	"errors"
	"github.com/jackc/pgx/v5/pgtype"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/onetime"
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

func TestSetPassword(t *testing.T) {
	pool := database(t)
	for _, id := range []string{"acme"} {
		if err := CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	u, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Username: "ada"}, Password: "long enough"})
	if err != nil {
		t.Fatal(err)
	}
	invited, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Username: "grace"}})
	if err != nil {
		t.Fatal(err)
	}
	gone, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Username: "gone"}, Password: "long enough"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, pool, "acme", gone.ID, "deleted"); err != nil {
		t.Fatal(err)
	}

	if err := SetPassword(ctx, pool, "acme", u.ID, "a different one"); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticateUser(ctx, pool, "acme", "ada", "long enough", nil); !errors.Is(err, ErrBadLogin) {
		t.Errorf("the old password works: %v", err)
	}
	if _, err := AuthenticateUser(ctx, pool, "acme", "ada", "a different one", nil); err != nil {
		t.Errorf("the new password: %v", err)
	}
	if err := SetPassword(ctx, pool, "acme", invited.ID, "set by an admin"); err != nil {
		t.Fatal(err)
	}
	if got, _ := GetUser(ctx, pool, "acme", invited.ID); got.State != "invited" {
		t.Errorf("state = %q, an invited user stays invited", got.State)
	}
	for name, err := range map[string]error{
		"too short":    SetPassword(ctx, pool, "acme", u.ID, "short"),
		"too long":     SetPassword(ctx, pool, "acme", u.ID, strings.Repeat("a", 1025)),
		"system admin": SetPassword(ctx, pool, SystemTenant, u.ID, "long enough"),
	} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"deleted user": SetPassword(ctx, pool, "acme", gone.ID, "a long password"),
		"unknown user": SetPassword(ctx, pool, "acme", pgtype.UUID{Valid: true}, "a long password"),
		"other tenant": SetPassword(ctx, pool, SystemTenant, u.ID, "a long enough password"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOneTimeTokensEndWithTheirReason(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	store := onetime.New(pool)
	issue := func(u User) string {
		token, err := store.Issue(ctx, onetime.Params{Tenant: "acme", Purpose: "email_verify", Subject: UUIDString(u.ID), TTL: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	works := func(token string) bool {
		_, err := store.Consume(ctx, "acme", "email_verify", token)
		return err == nil
	}
	u, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Email: "a@acme.com", Name: "A"}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Email: "b@acme.com"}})
	if err != nil {
		t.Fatal(err)
	}
	keep := issue(other)

	// Another name or the same email address leaves the token alone.
	token := issue(u)
	if _, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{Email: "A@acme.com", Name: "Ada"}); err != nil {
		t.Fatal(err)
	}
	if !works(token) {
		t.Fatal("a change that kept the email ended the token")
	}

	// A new email address ends it.
	token = issue(u)
	if _, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{Email: "new@acme.com"}); err != nil {
		t.Fatal(err)
	}
	if works(token) {
		t.Error("the token survived an email change")
	}

	// Deleting the user ends it.
	token = issue(u)
	if err := SetState(ctx, pool, "acme", u.ID, "deleted"); err != nil {
		t.Fatal(err)
	}
	if works(token) {
		t.Error("the token survived the deletion of the user")
	}
	if !works(keep) {
		t.Error("the token of another user ended")
	}
}

func TestEmailChangeKeepsSecurityNotices(t *testing.T) {
	pool := database(t)
	if err := CreateTenant(ctx, pool, "acme", "acme"); err != nil {
		t.Fatal(err)
	}
	u, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Email: "a@acme.com"}, Password: "long enough"})
	if err != nil {
		t.Fatal(err)
	}
	queue := func() {
		t.Helper()
		for _, kind := range []string{"notice_password_set", "password_reset", "invitation", "email_verification"} {
			if _, err := pool.Exec(ctx, `INSERT INTO email_queue (tenant_id, id, user_id, kind, payload, expires_at)
				VALUES ('acme', $1, $2, $3, '\x00', now() + interval '1 hour')`, kind, u.ID, kind); err != nil {
				t.Fatal(err)
			}
		}
	}
	kinds := func() string {
		t.Helper()
		var s string
		if err := pool.QueryRow(ctx, "SELECT coalesce(string_agg(kind, ',' ORDER BY kind), '') FROM email_queue").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	queue()
	if _, err := UpdateUser(ctx, pool, "acme", u.ID, Profile{Email: "b@acme.com"}); err != nil {
		t.Fatal(err)
	}
	if got := kinds(); got != "notice_password_set" {
		t.Errorf("after an email change the queue holds %q, want only the notice", got)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM email_queue"); err != nil {
		t.Fatal(err)
	}
	queue()
	if _, err := onetime.New(pool).Issue(ctx, onetime.Params{Tenant: "acme", Purpose: PurposeInvitation, Subject: UUIDString(u.ID), TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := RevokeInvitation(ctx, pool, "acme", u.ID); err != nil {
		t.Fatal(err)
	}
	if got := kinds(); got != "notice_password_set" {
		t.Errorf("after a revoked invitation the queue holds %q, want only the notice", got)
	}
}
