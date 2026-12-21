package oauth_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/token"
)

// A tenant administrator who may write clients cannot become the application
// that signs in the users of another client.
func TestLoginClientCannotBeTakenOver(t *testing.T) {
	f := newAuthFixture(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "client-admin", Permissions: []string{"tugra:clients:write"}}))
	must(directory.CreateClient(ctx, f.pool, "acme", directory.Client{ID: "admin", Grants: []string{directory.GrantClientCredentials}, ManagementAPI: true}))
	must(directory.AssignClientRole(ctx, f.pool, "acme", "admin", "client-admin"))
	discard := slog.New(slog.DiscardHandler)
	srv := httptest.NewServer(api.New(f.pool, management.NewAuthenticator(f.pool, f.keys, discard), f.keys, api.Mail{}, nil, publicURL, audit.NewRecorder(f.pool, discard), discard).Handler())
	t.Cleanup(srv.Close)
	bearer, err := token.NewIssuer(f.keys).Access(ctx, "acme", f.issuer, token.Access{Subject: "admin", Audience: "tugra", ClientID: "admin"})
	must(err)

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/tenants/acme/clients/web/secrets", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	res, err := http.DefaultClient.Do(req)
	must(err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	must(err)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(body), `"system_only"`) {
		// Show how far the secret gets.
		if _, after, found := strings.Cut(string(body), `"secret":"`); found {
			secret, _, _ := strings.Cut(after, `"`)
			s := f.start(t, custom())
			accepted := f.api(t, "web", secret, http.MethodPost, s.challenge+"/accept", acceptBody(directory.UUIDString(f.bob.ID), time.Now()))
			t.Errorf("accept a sign-in as another user with the new secret: %d", accepted.StatusCode)
		}
		t.Fatalf("add a secret to the login_client: %d, want 403 system_only", res.StatusCode)
	}
	if events := f.auditActions(t, "acme", "client.secret_add"); len(events) != 1 || events[0].Outcome != "denied" {
		t.Errorf("%+v", events)
	}
}
