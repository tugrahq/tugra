package session_test

import (
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/panelsession"
	"github.com/tugrahq/tugra/internal/sso"
)

// A sign-in checks the password before it opens the session. A change of the
// password that lands in between has ended the sessions of the user, and the
// late sign-in gets none.
func TestASignInThatAPasswordChangeOvertookGetsNoSession(t *testing.T) {
	f := newFixture(t)
	checked, err := directory.AuthenticateUser(ctx, f.pool, "acme", "ada@acme.com", "correct horse battery", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.SetPassword(ctx, f.pool, "acme", checked.ID, "another long password"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Start(ctx, "acme", issuerURL, checked, f.backend, f.backend.TokenAudience()); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("err = %v", err)
	}
	if n := f.count(t, "SELECT count(*) FROM sessions WHERE ended_at IS NULL"); n != 0 {
		t.Errorf("%d open sessions", n)
	}
	// Neither does a sign-in in a browser or in the admin panel, and the old
	// password does not come back through a change that was under way.
	browser, err := sso.NewService(f.pool, "https://id.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := browser.EstablishFor(ctx, httptest.NewRecorder(), "acme", checked.ID, sso.SignIn{Epoch: checked.SessionEpoch}); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("browser: %v", err)
	}
	panel, err := panelsession.NewService(panelsession.Options{Pool: f.pool, PublicURL: "https://id.example.com", CSRFKeys: [][]byte{make([]byte, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/", nil)
	if _, err := panel.Start(ctx, httptest.NewRecorder(), request, "acme", checked.ID, checked.SessionEpoch, []string{"pwd"}); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("panel: %v", err)
	}
	if err := directory.ChangeOwnPassword(ctx, f.pool, "acme", checked, "a password of the old sign-in", pgtype.UUID{}); !errors.Is(err, directory.ErrBadLogin) {
		t.Errorf("change: %v", err)
	}

	// A sign-in that begins afterwards works.
	checked, err = directory.AuthenticateUser(ctx, f.pool, "acme", "ada@acme.com", "another long password", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Start(ctx, "acme", issuerURL, checked, f.backend, f.backend.TokenAudience()); err != nil {
		t.Errorf("a new sign-in: %v", err)
	}
}
