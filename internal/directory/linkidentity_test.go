package directory

import (
	"errors"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

func TestLinkIdentityDoesNotNeedTheSameAddress(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	got, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, SocialClaims{Provider: "google", Subject: "g-1", Email: "Other@Example.net", EmailVerified: true})
	if err != nil {
		t.Fatal(err)
	}
	if got.Provider != "google" || got.Email != "other@example.net" || !got.ID.Valid {
		t.Errorf("identity %+v", got)
	}
	list, err := ListIdentities(ctx, f.pool, "acme", ada.ID)
	if err != nil || len(list) != 1 || list[0].ID != got.ID {
		t.Fatalf("list %+v %v", list, err)
	}
	if !f.hasPassword(ada.ID) || f.get(ada.ID).Email != "ada@example.com" {
		t.Error("linking changed the account")
	}
	// An identity without an address links too.
	if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, SocialClaims{Provider: "apple", Subject: "a-1"}); err != nil {
		t.Errorf("no address: %v", err)
	}
}

func TestLinkIdentityRefusals(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	bob := f.user("bob@example.com", stateActive, true)
	c := SocialClaims{Provider: "google", Subject: "g-1", Email: "x@example.net", EmailVerified: true}
	if _, err := LinkIdentity(ctx, f.pool, "acme", bob.ID, c); err != nil {
		t.Fatal(err)
	}
	if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, c); !errors.Is(err, ErrIdentityTaken) {
		t.Errorf("identity of another user: %v", err)
	}
	if _, err := LinkIdentity(ctx, f.pool, "acme", bob.ID, c); !errors.Is(err, ErrIdentityLinked) {
		t.Errorf("identity of the same user: %v", err)
	}
	if n := f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", ada.ID); n != 0 {
		t.Errorf("%d identities of ada", n)
	}
	// The same subject in another tenant is another identity.
	if err := CreateTenant(ctx, f.pool, "initech", "Initech"); err != nil {
		t.Fatal(err)
	}
	other, err := CreateUser(ctx, f.pool, "initech", NewUser{Profile: Profile{Email: "ada@example.com"}, Password: "a long enough password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LinkIdentity(ctx, f.pool, "initech", other.ID, c); err != nil {
		t.Errorf("another tenant: %v", err)
	}
	for name, claims := range map[string]SocialClaims{
		"unknown provider": {Provider: "github", Subject: "s"},
		"empty subject":    {Provider: "google"},
		"long subject":     {Provider: "google", Subject: string(make([]byte, 300))},
	} {
		if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, claims); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LinkIdentity(ctx, f.pool, SystemTenant, ada.ID, c); !errors.Is(err, ErrInvalid) {
		t.Errorf("system realm: %v", err)
	}
}

func TestLinkIdentityUserStates(t *testing.T) {
	f := newSocial(t)
	c := SocialClaims{Provider: "google", Subject: "g-1"}
	suspended := f.user("s@example.com", stateSuspended, true)
	if _, err := LinkIdentity(ctx, f.pool, "acme", suspended.ID, c); !errors.Is(err, ErrSocialUserNotUsable) {
		t.Errorf("suspended: %v", err)
	}
	invited := f.user("i@example.com", stateInvited, false)
	if _, err := LinkIdentity(ctx, f.pool, "acme", invited.ID, c); !errors.Is(err, ErrSocialUserNotUsable) {
		t.Errorf("invited: %v", err)
	}
	gone := f.user("d@example.com", stateActive, true)
	f.exec("UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL, name = '', metadata = '{}' WHERE id = $1", gone.ID)
	if _, err := LinkIdentity(ctx, f.pool, "acme", gone.ID, c); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
	if _, err := LinkIdentity(ctx, f.pool, "acme", pgtype.UUID{Valid: true, Bytes: [16]byte{9}}, c); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

// A deleted user may have left an identity behind (a replica of the previous
// release does not remove it): it is free.
func TestLinkIdentityTakesOverTheIdentityOfADeletedUser(t *testing.T) {
	f := newSocial(t)
	gone := f.user("d@example.com", stateActive, true)
	c := SocialClaims{Provider: "google", Subject: "g-1"}
	if _, err := LinkIdentity(ctx, f.pool, "acme", gone.ID, c); err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL, name = '', metadata = '{}' WHERE id = $1", gone.ID)
	ada := f.user("ada@example.com", stateActive, true)
	if _, err := LinkIdentity(ctx, f.pool, "acme", ada.ID, c); err != nil {
		t.Fatal(err)
	}
	if n := f.count("SELECT count(*) FROM user_identities WHERE user_id = $1", gone.ID); n != 0 {
		t.Errorf("the deleted user still has %d identities", n)
	}
}

func TestLinkIdentityRace(t *testing.T) {
	f := newSocial(t)
	ada := f.user("ada@example.com", stateActive, true)
	bob := f.user("bob@example.com", stateActive, true)
	c := SocialClaims{Provider: "google", Subject: "g-1"}
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, u := range []pgtype.UUID{ada.ID, bob.ID} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = LinkIdentity(ctx, f.pool, "acme", u, c)
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrIdentityTaken):
			t.Errorf("unexpected error %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d links won: %v", ok, errs)
	}
}

func TestRequireOtherSignInMethod(t *testing.T) {
	f := newSocial(t)
	q := dbgen.New(f.pool)
	link := func(user pgtype.UUID, subject string) pgtype.UUID {
		t.Helper()
		got, err := LinkIdentity(ctx, f.pool, "acme", user, SocialClaims{Provider: "google", Subject: subject})
		if err != nil {
			t.Fatal(err)
		}
		return got.ID
	}
	check := func(user pgtype.UUID, m SignInMethod) error {
		return RequireOtherSignInMethod(ctx, q, "acme", user, m)
	}
	t.Run("password only", func(t *testing.T) {
		u := f.user("a@example.com", stateActive, true)
		if err := check(u.ID, SignInMethod{Kind: MethodPassword}); !errors.Is(err, ErrLastSignInMethod) {
			t.Errorf("password: %v", err)
		}
		// An identity that the user does not have takes nothing away.
		if err := check(u.ID, SignInMethod{Kind: MethodIdentity, ID: pgtype.UUID{Valid: true, Bytes: [16]byte{3}}}); err != nil {
			t.Errorf("foreign identity: %v", err)
		}
	})
	t.Run("password and identity", func(t *testing.T) {
		u := f.user("b@example.com", stateActive, true)
		id := link(u.ID, "g-b")
		if err := check(u.ID, SignInMethod{Kind: MethodPassword}); err != nil {
			t.Errorf("password with an identity: %v", err)
		}
		if err := check(u.ID, SignInMethod{Kind: MethodIdentity, ID: id}); err != nil {
			t.Errorf("identity with a password: %v", err)
		}
	})
	t.Run("identity only", func(t *testing.T) {
		u := f.user("c@example.com", stateActive, true)
		first := link(u.ID, "g-c1")
		f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", u.ID)
		if err := check(u.ID, SignInMethod{Kind: MethodIdentity, ID: first}); !errors.Is(err, ErrLastSignInMethod) {
			t.Errorf("the only identity: %v", err)
		}
		second := link(u.ID, "g-c2")
		for _, id := range []pgtype.UUID{first, second} {
			if err := check(u.ID, SignInMethod{Kind: MethodIdentity, ID: id}); err != nil {
				t.Errorf("one of two identities: %v", err)
			}
		}
	})
	t.Run("unknown kind and user", func(t *testing.T) {
		u := f.user("d@example.com", stateActive, true)
		if err := check(u.ID, SignInMethod{Kind: "passkey"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("unknown kind: %v", err)
		}
		if err := check(pgtype.UUID{Valid: true, Bytes: [16]byte{7}}, SignInMethod{Kind: MethodPassword}); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown user: %v", err)
		}
	})
}

func TestHasPassword(t *testing.T) {
	f := newSocial(t)
	u := f.user("a@example.com", stateActive, true)
	if ok, err := HasPassword(ctx, f.pool, "acme", u.ID); err != nil || !ok {
		t.Errorf("with a password: %v %v", ok, err)
	}
	f.exec("UPDATE users SET password_hash = NULL WHERE id = $1", u.ID)
	if ok, err := HasPassword(ctx, f.pool, "acme", u.ID); err != nil || ok {
		t.Errorf("without: %v %v", ok, err)
	}
	if _, err := HasPassword(ctx, f.pool, "acme", pgtype.UUID{Valid: true, Bytes: [16]byte{7}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}
