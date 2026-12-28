package panelsession

import (
	"context"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/suspicious"
)

// A panel sign-in is watched like every other one, after the session exists.
func TestPanelSignInIsWatched(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	pool, err := db.Open(ctx, dbtest.New(t), logger)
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
	user, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "ada@acme.com"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE tenants SET suspicious_sign_in = 'notify' WHERE id = 'acme'"); err != nil {
		t.Fatal(err)
	}
	watch := suspicious.New(suspicious.Options{Pool: pool, Audit: audit.NewRecorder(pool, logger), Logger: logger})
	s, err := NewService(Options{Pool: pool, PublicURL: "https://id.example.com", CSRFKeys: [][]byte{[]byte("0123456789abcdef0123456789abcdef")}, Logger: logger, Watch: watch})
	if err != nil {
		t.Fatal(err)
	}
	start := func(ip string) {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/v1/sign-in", nil)
		r = r.WithContext(suspicious.WithClient(r.Context(), suspicious.ParseClient(ip, "Mozilla/5.0 (X11; Linux x86_64; rv:1) Firefox/1")))
		if _, err := s.Start(r.Context(), httptest.NewRecorder(), r, "acme", user.ID, user.SessionEpoch, []string{"pwd"}); err != nil {
			t.Fatal(err)
		}
	}
	start("203.0.113.5")
	start("198.51.100.5")
	events, err := audit.Query(ctx, pool, "acme", audit.Filter{Action: suspicious.Action}, 0, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("%v %+v", err, events)
	}
}
