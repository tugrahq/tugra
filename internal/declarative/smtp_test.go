package declarative_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/mail"
)

func mailStore(t *testing.T, pool *pgxpool.Pool) *mail.Store {
	t.Helper()
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return mail.NewStore(pool, box)
}

const withSMTP = `version: 1
system:
  smtp:
    host: 10.0.0.25
    username: mailer
    password: ${S1}
    from: no-reply@example.com
    allowed_sender_domains: [example.com]
tenants:
  - id: acme
    name: Acme
    smtp: {host: smtp.acme.example, port: 465, from: no-reply@acme.example, from_name: Acme}
`

func TestSMTPBlocksAreAppliedAndLocked(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	store := mailStore(t, pool)

	// What the API wrote before is replaced.
	mustApply(t, pool, "version: 1\ntenants:\n  - id: acme\n    name: Acme\n")
	other := mail.Settings{Host: "api.example.com", From: "a@example.com"}
	if err := store.Put(ctx, "acme", other, false); err != nil {
		t.Fatal(err)
	}
	r := mustApply(t, pool, withSMTP)
	if got := actions(r); !slices.Equal(got, []string{"created smtp system", "claimed smtp acme"}) {
		t.Fatalf("changes = %v", got)
	}
	system, err := store.Effective(ctx, directory.SystemTenant)
	if err != nil || system.Host != "10.0.0.25" || system.Password != secret("one") || !system.Trusted {
		t.Fatalf("system: %v %q", err, system.Host)
	}
	acme, err := store.Get(ctx, "acme")
	if err != nil || acme.Host != "smtp.acme.example" || acme.Security != mail.ImplicitTLS || !acme.Locked || acme.PasswordSet {
		t.Fatalf("acme: %+v %v", acme, err)
	}
	for _, trusted := range []bool{false, true} {
		if err := store.Put(ctx, "acme", other, trusted); !errors.Is(err, directory.ErrManaged) {
			t.Errorf("changing a locked block (trusted %v): %v", trusted, err)
		}
		if err := store.Delete(ctx, directory.SystemTenant); !errors.Is(err, directory.ErrManaged) {
			t.Errorf("deleting a locked block: %v", err)
		}
	}
	if r = mustApply(t, pool, withSMTP); len(r.Changes) != 0 {
		t.Errorf("applying twice changes %v", actions(r))
	}

	// A new password updates the stored one.
	f, err := declarative.Parse([]byte(strings.Replace(withSMTP, "${S1}", "${S2}", 1)), applyEnv)
	if err != nil {
		t.Fatal(err)
	}
	r, err = declarative.Apply(ctx, pool, f, store, idpStore(t, pool), nil, quiet)
	if err != nil || !slices.Equal(actions(r), []string{"updated smtp system"}) {
		t.Fatalf("new password: %v %v", actions(r), err)
	}

	// Without the blocks the settings stay and can be changed again.
	r = mustApply(t, pool, "version: 1\ntenants:\n  - id: acme\n    name: Acme\n")
	if got := actions(r); !slices.Equal(got, []string{"released smtp acme", "released smtp system"}) {
		t.Fatalf("changes = %v", got)
	}
	if acme, err = store.Get(ctx, "acme"); err != nil || acme.Locked || acme.Host != "smtp.acme.example" {
		t.Fatalf("released: %+v %v", acme, err)
	}
	if err := store.Put(ctx, "acme", other, false); err != nil {
		t.Errorf("changing released settings: %v", err)
	}
}

func TestWrongSMTPBlocks(t *testing.T) {
	const password = "PASSWORD-in-the-file"
	for name, c := range map[string]struct{ block, want string }{
		"unknown key":    {"{host: a.example.com, from: a@example.com, tls: true}", "tls"},
		"no host":        {"{from: a@example.com}", "host"},
		"no password":    {"{host: a.example.com, from: a@example.com, username: u}", "go together"},
		"bad from":       {"{host: a.example.com, from: nobody}", "from"},
		"tenant domains": {"{host: a.example.com, from: a@example.com, allowed_sender_domains: [example.com]}", "system only"},
		"bad security":   {"{host: a.example.com, from: a@example.com, security: none, username: u, password: " + password + "}", "security"},
		"reference":      {"{host: a.example.com, from: '${P}', username: u, password: '${P}'}", "from"},
	} {
		_, err := declarative.Parse([]byte("version: 1\ntenants:\n  - id: acme\n    smtp: "+c.block+"\n"),
			env(map[string]string{"P": password}, nil))
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), password) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
