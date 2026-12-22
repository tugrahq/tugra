package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/mail"
)

func TestMFAReset(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{
		"TUGRA_DATABASE_URL":   dbtest.New(t),
		"TUGRA_PUBLIC_URL":     "http://localhost:8080",
		"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		// The command neither reads this file nor creates the administrator.
		"TUGRA_CONFIG":         "/does/not/exist",
		"TUGRA_ADMIN_USERNAME": "initial",
		"TUGRA_ADMIN_PASSWORD": "correct horse battery",
	}
	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := execute(args, func(k string) string { return env[k] }, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	pool, err := db.Open(ctx, env["TUGRA_DATABASE_URL"], discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	count := func(query string) (n int) {
		t.Helper()
		if err := pool.QueryRow(ctx, query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// It does not run the migrations.
	if code, _, stderr := run("mfa", "reset", "admin"); code != 1 || stderr == "" {
		t.Fatalf("empty database: %d %s", code, stderr)
	}
	if count("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'") != 0 {
		t.Fatal("the command ran migrations")
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	user := func(tenant, username, email string) pgtype.UUID {
		t.Helper()
		u, err := directory.CreateUser(ctx, pool, tenant, directory.NewUser{Profile: directory.Profile{Username: username, Email: email}, Password: "correct horse battery"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at) VALUES ($1, $2, 'do-not-print', now())", tenant, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "INSERT INTO sso_sessions (tenant_id, user_id, token_hash) VALUES ($1, $2, decode(md5($3), 'hex'))", tenant, u.ID, username); err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	admin := user(directory.SystemTenant, "admin", "admin@example.com")
	user("acme", "ada", "ada@example.com")

	for name, login := range map[string]string{"unknown": "nobody", "tenant user": "ada", "tenant email": "ada@example.com"} {
		if code, stdout, stderr := run("mfa", "reset", login); code != 1 || !strings.Contains(stderr, "no user of the system realm") {
			t.Errorf("%s: %d %s %s", name, code, stdout, stderr)
		}
	}
	if count("SELECT count(*) FROM totp_factors") != 2 || count("SELECT count(*) FROM audit_events") != 0 {
		t.Fatal("a refused reset changed something")
	}

	// With an SMTP server configured, the reset queues a notice for the server to send.
	box, err := encrypt.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := mail.NewStore(pool, box).Put(ctx, directory.SystemTenant, mail.Settings{Host: "smtp.example.com", From: "no-reply@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run("mfa", "reset", "Admin@Example.com")
	if code != 0 || stderr != "" || !strings.Contains(stdout, directory.UUIDString(admin)) || strings.Contains(stdout, "do-not-print") {
		t.Fatalf("%d %s %s", code, stdout, stderr)
	}
	if count("SELECT count(*) FROM totp_factors WHERE tenant_id = 'system'") != 0 || count("SELECT count(*) FROM totp_factors") != 1 {
		t.Error("the wrong factors are gone")
	}
	if count("SELECT count(*) FROM sso_sessions WHERE tenant_id = 'system' AND ended_at IS NULL") != 0 ||
		count("SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL") != 1 {
		t.Error("the wrong sessions ended")
	}
	if count("SELECT count(*) FROM email_queue WHERE tenant_id = 'system' AND kind = 'notice_mfa_reset'") != 1 || count("SELECT count(*) FROM email_queue") != 1 {
		t.Error("the notice of the reset is not queued, or too many are")
	}
	if count("SELECT count(*) FROM users WHERE tenant_id = 'system'") != 1 {
		t.Error("the command created the initial administrator")
	}
	events, err := audit.List(ctx, pool, directory.SystemTenant, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := audit.Actor{Type: audit.CommandLine, ID: "mfa reset", Realm: directory.SystemTenant}
	if len(events) != 1 || events[0].Action != "user.mfa_reset" || events[0].Outcome != audit.Success ||
		events[0].Actor != want || events[0].Target != (audit.Target{Type: "user", ID: directory.UUIDString(admin)}) {
		t.Errorf("events %+v", events)
	}

	// Nothing left to reset.
	if code, _, stderr := run("mfa", "reset", "admin"); code != 1 || !strings.Contains(stderr, "no second factor") {
		t.Errorf("%d %s", code, stderr)
	}
	// A wrong command line reaches nothing.
	for _, args := range [][]string{{"mfa"}, {"mfa", "reset"}, {"mfa", "reset", ""}, {"mfa", "remove", "admin"}, {"mfa", "reset", "admin", "more"}} {
		if code, _, stderr := run(args...); code != 2 || !strings.Contains(stderr, "tugra mfa reset <login>") {
			t.Errorf("%q: %d %s", args, code, stderr)
		}
	}
}
