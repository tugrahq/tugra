package signin_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

func (f fixture) events(t *testing.T, tenant string) []audit.Stored {
	t.Helper()
	events, err := audit.List(context.Background(), f.pool, tenant, 0, 500)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(events) // oldest first
	return events
}

func actions(events []audit.Stored) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Action+"/"+e.Outcome)
	}
	return out
}

func TestSignInsAreAudited(t *testing.T) {
	f := newFixture(t)
	const password = "correct horse battery"
	f.backend(t, login("ada", "a wrong password"))
	f.backend(t, login("nobody@acme.com", "another wrong one"))
	access, refresh := f.signedIn(t)
	sid := sessionID(t, access)
	f.refresh(t, "backend", refresh)
	f.signOut(t, request{client: "backend", secret: f.secrets["backend"], body: `{"session_id": "` + sid + `"}`})
	b, _ := json.Marshal(map[string]string{"login": "ada", "password": password, "new_password": "brand new password"})
	f.send(t, request{path: "/t/acme/change-password", client: "backend", secret: f.secrets["backend"], body: string(b)})

	events := f.events(t, "acme")
	want := []string{
		"user.sign_in/failure", "user.sign_in/failure", "user.sign_in/success", "session.end/success", "user.password_change/success",
	}
	if got := actions(events); !slices.Equal(got, want) {
		t.Fatalf("events %v, want %v", got, want)
	}
	// A failure names the client and the reason. It does not say whether the
	// account exists, and it keeps no login, which may be a password in the wrong field.
	for _, e := range events[:2] {
		if e.Actor.Type != audit.Anonymous || e.Actor.ID != "" || e.Target.Type != "client" || e.Target.ID != "backend" || e.Details["reason"] != "invalid_credentials" {
			t.Errorf("failure %+v", e)
		}
	}
	// The successes name the user who did it.
	ada := directory.UUIDString(f.ada.ID)
	if s := events[2]; s.Actor.Type != audit.User || s.Actor.ID != ada || s.Actor.Realm != "acme" || s.Details["client"] != "backend" || s.Details["audience"] != "billing-api" {
		t.Errorf("sign-in %+v", s)
	}
	if s := events[3]; s.Actor.Type != audit.Client || s.Actor.ID != "backend" || s.Target.ID != sid {
		t.Errorf("sign-out %+v", s)
	}
	if s := events[4]; s.Actor.ID != ada || s.Target.ID != ada {
		t.Errorf("password change %+v", s)
	}
	// Other tenants do not see them.
	if got := f.events(t, "globex"); len(got) != 0 {
		t.Errorf("globex has %v", actions(got))
	}
}

func TestLockoutAndReuseAreAudited(t *testing.T) {
	f := newFixture(t)
	for range 7 {
		f.backend(t, login("ada", "wrong"))
	}
	reasons := map[any]int{}
	for _, e := range f.events(t, "acme") {
		reasons[e.Details["reason"]]++
	}
	if reasons["invalid_credentials"] != 5 || reasons["rate_limited"] != 2 {
		t.Errorf("reasons %v", reasons)
	}

	g := newFixture(t)
	access, refresh := g.signedIn(t)
	g.refresh(t, "backend", refresh)
	g.exec(t, "UPDATE refresh_tokens SET used_at = now() - interval '11 seconds' WHERE used_at IS NOT NULL")
	g.refresh(t, "backend", refresh)
	events := g.events(t, "acme")
	last := events[len(events)-1]
	if last.Action != "session.reuse_detected" || last.Outcome != audit.Failure || last.Actor.ID != "backend" ||
		last.Target.ID != sessionID(t, access) || last.Details["user"] != directory.UUIDString(g.ada.ID) {
		t.Errorf("%+v", last)
	}
}

// Nothing secret is stored or logged, whatever the outcome.
func TestNoSecretsInEventsOrLogs(t *testing.T) {
	f := newFixture(t)
	// The OIDC library logs through the default logger.
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	secrets := []string{"correct horse battery", "a wrong password", "brand new password", "another long password", f.secrets["backend"], f.secrets["ops"], "not-the-secret-123"}
	f.backend(t, login("ada", "a wrong password"))
	f.backend(t, login("ada@acme.com", "correct horse battery"))
	access, refresh := f.signedIn(t)
	f.refresh(t, "backend", refresh)
	f.refresh(t, "backend", "made-up-refresh-token")
	f.send(t, request{path: "/t/acme/sign-in", client: "backend", secret: "not-the-secret-123", body: login("ada", "correct horse battery")})
	b, _ := json.Marshal(map[string]string{"login": "ada", "password": "correct horse battery", "new_password": "brand new password"})
	f.send(t, request{path: "/t/acme/change-password", client: "backend", secret: f.secrets["backend"], body: string(b)})
	secrets = append(secrets, access, refresh)

	rows, err := f.pool.Query(context.Background(), "SELECT row_to_json(a)::text FROM audit_events a")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var dump strings.Builder
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		dump.WriteString(row)
	}
	if dump.Len() == 0 || f.logs.String() == "" {
		t.Fatal("no events or no log lines to check")
	}
	for _, secret := range secrets {
		if strings.Contains(dump.String(), secret) {
			t.Errorf("an event holds %q", secret)
		}
		if strings.Contains(f.logs.String(), secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}
