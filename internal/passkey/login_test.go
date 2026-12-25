package passkey_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

func signIn(t *testing.T, s *passkey.Store, tenant string, a *passkeytest.Authenticator) (passkey.Assertion, error) {
	t.Helper()
	options, token, err := s.BeginLogin(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	return s.FinishLogin(ctx, tenant, token, a.Get(options))
}

func TestSignInWithAPasskey(t *testing.T) {
	s, ada, _ := setup(t)
	a := passkeytest.New(publicURL)
	p, err := register(t, s, ada, a, "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	got, err := signIn(t, s, "acme", a)
	if err != nil {
		t.Fatal(err)
	}
	if got.User != ada.ID || got.Passkey != p.ID || !got.UserVerified || got.BackedUp {
		t.Errorf("%+v", got)
	}
	list, _ := s.List(ctx, "acme", ada.ID)
	if len(list) != 1 || list[0].LastUsedAt.IsZero() {
		t.Errorf("last used not set: %+v", list)
	}
	// Without user verification the answer says so.
	b := passkeytest.New(publicURL)
	b.Flags = passkeytest.BackupEli | passkeytest.BackupState
	if _, err := register(t, s, ada, b, "Synced"); err != nil {
		t.Fatal(err)
	}
	got, err = signIn(t, s, "acme", b)
	if err != nil || got.UserVerified || !got.BackedUp {
		t.Errorf("%+v %v", got, err)
	}
}

func TestSignInRefusals(t *testing.T) {
	s, pool, ada, bob := setupPool(t)
	if err := directory.CreateTenant(ctx, pool, "globex", "Globex"); err != nil {
		t.Fatal(err)
	}
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	// Wrong origin and wrong relying party.
	for name, mod := range map[string]func(*passkeytest.Authenticator){
		"origin": func(x *passkeytest.Authenticator) { x.Origin = "https://evil.example.com" },
		"rp id":  func(x *passkeytest.Authenticator) { x.RPID = "evil.example.com" },
	} {
		c := *a
		mod(&c)
		if _, err := signIn(t, s, "acme", &c); !errors.Is(err, passkey.ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unknown credential, and one without a user handle.
	if _, err := signIn(t, s, "acme", passkeytest.New(publicURL)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("unknown: %v", err)
	}
	c := *a
	c.UserHandle = nil
	if _, err := signIn(t, s, "acme", &c); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("no handle: %v", err)
	}
	// The handle of another user does not make the passkey theirs.
	c = *a
	c.UserHandle = bob.ID.Bytes[:]
	if _, err := signIn(t, s, "acme", &c); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("wrong user handle: %v", err)
	}
	// A credential of another tenant is not known in this one.
	if _, err := signIn(t, s, "globex", a); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("other tenant: %v", err)
	}
	// Junk.
	_, token, _ := s.BeginLogin(ctx, "acme")
	if _, err := s.FinishLogin(ctx, "acme", token, []byte(`{}`)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("junk: %v", err)
	}
	if err := directory.SetState(ctx, pool, "acme", ada.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, s, "acme", a); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("suspended: %v", err)
	}
	if _, err := s.FinishLogin(ctx, "acme", "nope", a.Get([]byte(`{"publicKey":{"challenge":"AAAA"}}`))); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("unknown ceremony: %v", err)
	}
}

func TestACeremonyOfOneKindIsNotAnother(t *testing.T) {
	s, ada, _ := setup(t)
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	// A registration ceremony is not a sign-in ceremony.
	options, token, _ := s.Begin(ctx, "acme", ada.ID, "ada", "Ada")
	_ = options
	loginOptions, _, _ := s.BeginLogin(ctx, "acme")
	if _, err := s.FinishLogin(ctx, "acme", token, a.Get(loginOptions)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("registration ceremony: %v", err)
	}
	// A ceremony for a user is not one for nobody, nor for another user.
	opts, tok, err := s.BeginAssertion(ctx, "acme", ada.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishLogin(ctx, "acme", tok, a.Get(opts)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("assertion ceremony as sign-in: %v", err)
	}
}

func TestACeremonyIsUsedOnceAndAtOnce(t *testing.T) {
	s, ada, _ := setup(t)
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	options, token, _ := s.BeginLogin(ctx, "acme")
	response := a.Get(options)
	var wg sync.WaitGroup
	results := make([]error, 4)
	for i := range results {
		wg.Go(func() { _, results[i] = s.FinishLogin(ctx, "acme", token, response) })
	}
	wg.Wait()
	ok := 0
	for _, err := range results {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d of 4 signed in: %v", ok, results)
	}
	if _, err := s.FinishLogin(ctx, "acme", token, response); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("replay: %v", err)
	}
}

func TestTheSignatureCounter(t *testing.T) {
	s, ada, _ := setup(t)
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := signIn(t, s, "acme", a); err != nil {
			t.Fatal(err)
		}
	}
	// A copy that is behind: the counter goes back.
	before := a.Count
	a.Count = 1
	if _, err := signIn(t, s, "acme", a); !errors.Is(err, passkey.ErrCloned) {
		t.Fatalf("rollback: %v", err)
	}
	if list, _ := s.List(ctx, "acme", ada.ID); !list[0].CloneWarning {
		t.Error("the passkey is not marked")
	}
	// The same counter twice is a replay of an answer.
	a.Count, a.Fixed = before, true
	if _, err := signIn(t, s, "acme", a); !errors.Is(err, passkey.ErrCloned) {
		t.Errorf("same counter: %v", err)
	}
	// The genuine one goes on.
	a.Fixed, a.Count = false, before+10
	if _, err := signIn(t, s, "acme", a); err != nil {
		t.Errorf("after: %v", err)
	}
}

func TestASyncedPasskeyThatReportsZeroIsNotRefused(t *testing.T) {
	s, ada, _ := setup(t)
	a := passkeytest.New(publicURL)
	a.Fixed, a.Count = true, 0
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := signIn(t, s, "acme", a); err != nil {
			t.Fatalf("zero counter: %v", err)
		}
	}
	if list, _ := s.List(ctx, "acme", ada.ID); list[0].CloneWarning {
		t.Error("marked")
	}
}

func TestPasskeyAsSecondFactor(t *testing.T) {
	s, ada, bob := setup(t)
	a, b := passkeytest.New(publicURL), passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := register(t, s, bob, b, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.BeginAssertion(ctx, "acme", ada.ID); err != nil {
		t.Fatal(err)
	}
	options, token, _ := s.BeginAssertion(ctx, "acme", ada.ID)
	got, err := s.FinishAssertion(ctx, "acme", ada.ID, token, a.Get(options))
	if err != nil || got.User != ada.ID {
		t.Fatalf("%+v %v", got, err)
	}
	// The passkey of another user does not answer the challenge of ada.
	options, token, _ = s.BeginAssertion(ctx, "acme", ada.ID)
	if _, err := s.FinishAssertion(ctx, "acme", ada.ID, token, b.Get(options)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("another user's passkey: %v", err)
	}
	// The ceremony of ada is not usable for bob.
	options, token, _ = s.BeginAssertion(ctx, "acme", ada.ID)
	if _, err := s.FinishAssertion(ctx, "acme", bob.ID, token, b.Get(options)); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("ceremony of another user: %v", err)
	}
	// A user without a passkey has no ceremony.
	if _, _, err := s.BeginAssertion(ctx, "acme", directory.User{}.ID); err == nil {
		t.Error("a ceremony for nobody")
	}
}

func TestTheLastWayToSignInIsNotRemoved(t *testing.T) {
	s, pool, ada, _ := setupPool(t)
	a, b := passkeytest.New(publicURL), passkeytest.New(publicURL)
	first, err := register(t, s, ada, a, "one")
	if err != nil {
		t.Fatal(err)
	}
	second, err := register(t, s, ada, b, "two")
	if err != nil {
		t.Fatal(err)
	}
	// With a password the last passkey can go.
	if _, err := pool.Exec(ctx, `UPDATE users SET password_hash = NULL WHERE id = $1`, ada.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Remove(ctx, "acme", ada.ID, first.ID); err != nil {
		t.Fatalf("one of two: %v", err)
	}
	if _, err := s.Remove(ctx, "acme", ada.ID, second.ID); !errors.Is(err, directory.ErrLastSignInMethod) {
		t.Errorf("the last one: %v", err)
	}
	if n, _ := s.Count(ctx, "acme", ada.ID); n != 1 {
		t.Errorf("%d left", n)
	}
}

func TestResponsesOfTheWrongSizeAreRefused(t *testing.T) {
	s, ada, _ := setup(t)
	if _, err := register(t, s, ada, passkeytest.New(publicURL), ""); err != nil {
		t.Fatal(err)
	}
	for name, response := range map[string][]byte{"empty": nil, "huge": []byte(repeat("a", 1<<20))} {
		_, token, _ := s.BeginLogin(ctx, "acme")
		if _, err := s.FinishLogin(ctx, "acme", token, response); !errors.Is(err, passkey.ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestACorruptRecordDoesNotSignIn(t *testing.T) {
	s, pool, ada, _ := setupPool(t)
	a := passkeytest.New(publicURL)
	if _, err := register(t, s, ada, a, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE passkeys SET credential = '"nope"'`); err != nil {
		t.Fatal(err)
	}
	if _, err := signIn(t, s, "acme", a); !errors.Is(err, passkey.ErrAssertion) {
		t.Errorf("corrupt: %v", err)
	}
	if _, _, err := s.BeginAssertion(ctx, "acme", ada.ID); err == nil {
		t.Error("an assertion over a corrupt record")
	}
}
