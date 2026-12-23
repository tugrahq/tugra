package api_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
)

func TestConfigOwnedObjectsAreRejected(t *testing.T) {
	f := newFixture(t)
	file, err := declarative.Parse([]byte(`version: 1
tenants:
  - id: acme
    adopt: true
    permissions: [ledger:read]
    roles:
      - id: ledger
        name: Ledger
        permissions: [ledger:read]
    clients:
      - id: ledgerapp
        name: Ledger app
        secret: `+secret("api")+`
        grants: [client_credentials]
`), declarative.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarative.Apply(context.Background(), f.pool, file, f.mail, f.idps, nil, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	const managed = "managed_by_configuration"
	f.expectError(t, 409, managed, f.root, "PUT", "/tenants/acme/settings", map[string]any{"refresh_idle_seconds": 3600, "refresh_max_seconds": 86400})
	f.expectError(t, 409, managed, f.root, "PUT", "/tenants/acme/roles/ledger", map[string]any{"name": "x", "permissions": []string{}})
	f.expectError(t, 409, managed, f.root, "DELETE", "/tenants/acme/roles/ledger", nil)
	f.expectError(t, 409, managed, f.root, "DELETE", "/tenants/acme/permissions/ledger:read", nil)
	f.expectError(t, 409, managed, f.root, "PUT", "/tenants/acme/clients/ledgerapp", map[string]any{"name": "x", "grants": []string{}})
	f.expectError(t, 409, managed, f.root, "DELETE", "/tenants/acme/clients/ledgerapp", nil)
	f.expectError(t, 409, managed, f.root, "POST", "/tenants/acme/clients/ledgerapp/secrets", nil)
	// What the file does not own stays open: the other objects of the same tenant.
	f.expect(t, 201, f.root, "POST", "/tenants/acme/roles", map[string]any{"id": "mine", "permissions": []string{}})
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/roles/mine", nil)
}

// secret returns a client secret of the length the API requires.
func secret(tag string) string { return "SECRET-" + tag + "-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" }
