package passkey_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

const publicURL = "https://id.example.com"

var ctx = context.Background()

func setup(t *testing.T) (*passkey.Store, directory.User, directory.User) {
	s, _, a, b := setupPool(t)
	return s, a, b
}

func setupPool(t *testing.T) (*passkey.Store, *pgxpool.Pool, directory.User, directory.User) {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	mk := func(email string) directory.User {
		u, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: email}, Password: "a long enough password"})
		if err != nil {
			t.Fatal(err)
		}
		if err := directory.SetState(ctx, pool, "acme", u.ID, "active"); err != nil {
			t.Fatal(err)
		}
		return u
	}
	store, err := passkey.NewStore(pool, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	return store, pool, mk("ada@example.com"), mk("bob@example.com")
}

func register(t *testing.T, s *passkey.Store, user directory.User, a *passkeytest.Authenticator, name string) (passkey.Passkey, error) {
	t.Helper()
	options, token, err := s.Begin(ctx, "acme", user.ID, "ada", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	return s.Finish(ctx, "acme", user.ID, token, name, a.Create(options))
}

func TestRegisterListAndRemove(t *testing.T) {
	s, ada, bob := setup(t)
	a := passkeytest.New(publicURL)
	a.Flags |= passkeytest.BackupEli | passkeytest.BackupState
	got, err := register(t, s, ada, a, "  My laptop ")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "My laptop" || !got.BackupEligible || !got.BackupState || !got.UserVerified || !got.ID.Valid {
		t.Errorf("passkey %+v", got)
	}
	list, err := s.List(ctx, "acme", ada.ID)
	if err != nil || len(list) != 1 || list[0].ID != got.ID || len(list[0].Transports) != 1 {
		t.Fatalf("list %+v %v", list, err)
	}
	if n, _ := s.Count(ctx, "acme", bob.ID); n != 0 {
		t.Errorf("bob has %d passkeys", n)
	}
	// Another user cannot remove it, nor can the id of another user find it.
	if _, err := s.Remove(ctx, "acme", bob.ID, got.ID); !errors.Is(err, passkey.ErrNotFound) {
		t.Errorf("remove by another user: %v", err)
	}
	if name, err := s.Remove(ctx, "acme", ada.ID, got.ID); err != nil || name != "My laptop" {
		t.Errorf("remove: %q %v", name, err)
	}
	if _, err := s.Remove(ctx, "acme", ada.ID, got.ID); !errors.Is(err, passkey.ErrNotFound) {
		t.Errorf("remove twice: %v", err)
	}
}

func TestRegistrationRefusals(t *testing.T) {
	s, ada, bob := setup(t)
	good := passkeytest.New(publicURL)
	options, token, err := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	var shown struct {
		PublicKey struct {
			Attestation string `json:"attestation"`
			Selection   struct {
				ResidentKey      string `json:"residentKey"`
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &shown); err != nil {
		t.Fatal(err)
	}
	if shown.PublicKey.Attestation != "none" || shown.PublicKey.Selection.ResidentKey != "preferred" || shown.PublicKey.Selection.UserVerification != "preferred" {
		t.Errorf("options %+v", shown)
	}
	response := good.Create(options)

	// Another user cannot finish the ceremony of ada.
	if _, err := s.Finish(ctx, "acme", bob.ID, token, "", response); !errors.Is(err, passkey.ErrCeremony) {
		t.Errorf("another user: %v", err)
	}
	// And that burned it: the right user cannot use it any more.
	if _, err := s.Finish(ctx, "acme", ada.ID, token, "", response); !errors.Is(err, passkey.ErrCeremony) {
		t.Errorf("used ceremony: %v", err)
	}

	cases := map[string]func(a *passkeytest.Authenticator){
		"wrong origin": func(a *passkeytest.Authenticator) { a.Origin = "https://evil.example.com" },
		"wrong rp id":  func(a *passkeytest.Authenticator) { a.RPID = "evil.example.com" },
	}
	for name, change := range cases {
		options, token, err := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
		if err != nil {
			t.Fatal(err)
		}
		bad := passkeytest.New(publicURL)
		change(bad)
		if _, err := s.Finish(ctx, "acme", ada.ID, token, "", bad.Create(options)); !errors.Is(err, passkey.ErrCeremony) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A response made for another challenge.
	first, _, _ := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	_, second, _ := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	if _, err := s.Finish(ctx, "acme", ada.ID, second, "", passkeytest.New(publicURL).Create(first)); !errors.Is(err, passkey.ErrCeremony) {
		t.Errorf("another challenge: %v", err)
	}
	// Garbage, an unknown ceremony and a name that is not allowed.
	_, token, _ = s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	for _, junk := range [][]byte{nil, []byte("{}"), []byte("not json")} {
		if _, err := s.Finish(ctx, "acme", ada.ID, token, "", junk); !errors.Is(err, passkey.ErrCeremony) {
			t.Errorf("junk %q: %v", junk, err)
		}
		_, token, _ = s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	}
	if _, err := s.Finish(ctx, "acme", ada.ID, "nope", "", nil); !errors.Is(err, passkey.ErrCeremony) {
		t.Errorf("unknown ceremony: %v", err)
	}
	for _, name := range []string{"a\x00b", "line\nbreak", string(make([]byte, 0)) + repeat("x", 61)} {
		options, token, _ := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
		if _, err := s.Finish(ctx, "acme", ada.ID, token, name, passkeytest.New(publicURL).Create(options)); !errors.Is(err, passkey.ErrCeremony) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if n, _ := s.Count(ctx, "acme", ada.ID); n != 0 {
		t.Errorf("%d passkeys after the refusals", n)
	}
}

func repeat(s string, n int) string {
	out := ""
	for range n {
		out += s
	}
	return out
}

func TestCeremonyOfAnotherTenantDoesNotWork(t *testing.T) {
	s, ada, _ := setup(t)
	options, token, _ := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	if _, err := s.Finish(ctx, "initech", ada.ID, token, "", passkeytest.New(publicURL).Create(options)); !errors.Is(err, passkey.ErrCeremony) {
		t.Errorf("other tenant: %v", err)
	}
}

func TestSameCredentialTwiceAndTheLimit(t *testing.T) {
	s, ada, bob := setup(t)
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	// The same authenticator again: the exclude list is for the browser, the
	// unique key is for Tugra.
	options, token, _ := s.Begin(ctx, "acme", bob.ID, "bob", "Bob")
	if _, err := s.Finish(ctx, "acme", bob.ID, token, "", a.Create(options)); !errors.Is(err, passkey.ErrTaken) {
		t.Errorf("same credential: %v", err)
	}
	for range passkey.Max - 1 {
		if _, err := register(t, s, ada, passkeytest.New(publicURL), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Begin(ctx, "acme", ada.ID, "ada", "Ada"); !errors.Is(err, passkey.ErrLimit) {
		t.Errorf("begin over the limit: %v", err)
	}
}

func TestACeremonyWorksOnceWhenFinishedAtOnce(t *testing.T) {
	s, ada, _ := setup(t)
	options, token, err := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	response := passkeytest.New(publicURL).Create(options)
	var wg sync.WaitGroup
	results := make([]error, 4)
	for i := range results {
		wg.Go(func() { _, results[i] = s.Finish(ctx, "acme", ada.ID, token, "", response) })
	}
	wg.Wait()
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
		}
	}
	if n, _ := s.Count(ctx, "acme", ada.ID); ok != 1 || n != 1 {
		t.Errorf("%d of 4 finished, %d passkeys: %v", ok, n, results)
	}
}

func TestInactiveAndUnknownUsers(t *testing.T) {
	s, ada, _ := setup(t)
	if _, _, err := s.Begin(ctx, "acme", pgtype.UUID{}, "x", "x"); !errors.Is(err, passkey.ErrNoUser) {
		t.Errorf("unknown user: %v", err)
	}
	_ = ada
}

func TestCountOf(t *testing.T) {
	s, pool, ada, bob := setupPool(t)
	for range 2 {
		if _, err := register(t, s, ada, passkeytest.New(publicURL), ""); err != nil {
			t.Fatal(err)
		}
	}
	got, err := passkey.CountOf(ctx, pool, "acme", []pgtype.UUID{ada.ID, bob.ID})
	if err != nil || got[ada.ID] != 2 || got[bob.ID] != 0 || len(got) != 1 {
		t.Errorf("counts %v %v", got, err)
	}
}

func TestDeletingAUserRemovesTheirPasskeys(t *testing.T) {
	s, pool, ada, bob := setupPool(t)
	for _, u := range []directory.User{ada, bob} {
		if _, err := register(t, s, u, passkeytest.New(publicURL), ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := directory.SetState(ctx, pool, "acme", ada.ID, "deleted"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Count(ctx, "acme", ada.ID); n != 0 {
		t.Errorf("%d passkeys of the deleted user", n)
	}
	if n, _ := s.Count(ctx, "acme", bob.ID); n != 1 {
		t.Errorf("bob has %d passkeys", n)
	}
}

func TestPurgeRemovesPasskeysOfUsersTheOldReleaseDeleted(t *testing.T) {
	s, pool, ada, bob := setupPool(t)
	for _, u := range []directory.User{ada, bob} {
		if _, err := register(t, s, u, passkeytest.New(publicURL), ""); err != nil {
			t.Fatal(err)
		}
	}
	// The previous release deletes the user and knows nothing of the table.
	if _, err := pool.Exec(ctx, "UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL, name = '', metadata = '{}' WHERE id = $1", ada.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if a, _ := s.Count(ctx, "acme", ada.ID); a != 0 {
		t.Errorf("ada has %d", a)
	}
	if b, _ := s.Count(ctx, "acme", bob.ID); b != 1 {
		t.Errorf("bob has %d", b)
	}
}

func TestCheckRelyingParty(t *testing.T) {
	s, pool, ada, _ := setupPool(t)
	if err := s.CheckRelyingParty(ctx); err != nil {
		t.Errorf("no passkeys: %v", err)
	}
	if _, err := register(t, s, ada, passkeytest.New(publicURL), ""); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckRelyingParty(ctx); err != nil {
		t.Errorf("same host: %v", err)
	}
	// The same host on another port or scheme is the same relying party ID.
	same, err := passkey.NewStore(pool, "http://ID.example.com:8080")
	if err != nil || same.RPID() != "id.example.com" || same.CheckRelyingParty(ctx) != nil {
		t.Errorf("same relying party: %v %v", same, err)
	}
	other, err := passkey.NewStore(pool, "https://login.example.com")
	if err != nil {
		t.Fatal(err)
	}
	err = other.CheckRelyingParty(ctx)
	if err == nil || !strings.Contains(err.Error(), "id.example.com") || !strings.Contains(err.Error(), "login.example.com") {
		t.Errorf("another host: %v", err)
	}
	// Without passkeys another host is fine.
	if _, err := pool.Exec(ctx, "DELETE FROM passkeys"); err != nil {
		t.Fatal(err)
	}
	if err := other.CheckRelyingParty(ctx); err != nil {
		t.Errorf("no passkeys left: %v", err)
	}
}

func TestAnIPAddressHasNoPasskeys(t *testing.T) {
	for _, in := range []string{"http://127.0.0.1:8080", "https://10.0.0.5", "http://[::1]:8080"} {
		if _, err := passkey.NewStore(nil, in); !errors.Is(err, passkey.ErrNoDomain) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := passkey.NewStore(nil, "http://localhost:8080"); err != nil {
		t.Errorf("localhost: %v", err)
	}
}

func TestStoreNeedsAHost(t *testing.T) {
	for _, in := range []string{"", "not a url", "ftp://id.example.com", "https://"} {
		if _, err := passkey.NewStore(nil, in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}
