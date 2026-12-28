package directory

import (
	"context"
	"testing"
)

func TestADeletedUserKeepsNoConsent(t *testing.T) {
	ctx := context.Background()
	pool, ada, _ := tenants(t)
	if err := CreateClient(ctx, pool, "acme", Client{ID: "third", RequireConsent: true, Grants: []string{GrantAuthorizationCode}, RedirectURIs: []string{"https://third.example.com/cb"}, Scopes: []string{ScopeOpenID}}); err != nil {
		t.Fatal(err)
	}
	if err := GrantConsent(ctx, pool, "acme", ada, "third", []string{ScopeOpenID}); err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, pool, "acme", ada, stateDeleted); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM consents").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d consents, %v", n, err)
	}
}
