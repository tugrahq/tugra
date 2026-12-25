package directory

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// tenants creates two tenants that each have a permission, a role and a user.
func tenants(t *testing.T) (pool *pgxpool.Pool, acme, globex pgtype.UUID) {
	t.Helper()
	pool = database(t)
	ids := map[string]*pgtype.UUID{"acme": &acme, "globex": &globex}
	for tenant, id := range ids {
		if err := CreateTenant(ctx, pool, tenant, tenant); err != nil {
			t.Fatal(err)
		}
		u, err := CreateUser(ctx, pool, tenant, NewUser{Profile: Profile{Username: "ada"}})
		if err != nil {
			t.Fatal(err)
		}
		*id = u.ID
		if err := CreatePermission(ctx, pool, tenant, tenant+":read"); err != nil {
			t.Fatal(err)
		}
		if err := CreateRole(ctx, pool, tenant, Role{ID: tenant + "-role", Permissions: []string{tenant + ":read"}}); err != nil {
			t.Fatal(err)
		}
	}
	return pool, acme, globex
}

func access(t *testing.T, pool *pgxpool.Pool, tenant string, user pgtype.UUID) Access {
	t.Helper()
	a, err := UserAccess(ctx, pool, tenant, user)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRolesAddUpToAccess(t *testing.T) {
	pool, ada, _ := tenants(t)
	if err := CreatePermission(ctx, pool, "acme", "invoice:write"); err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{
		{ID: "viewer", Name: "Viewer"}, // permissions are optional
		{ID: "manager", Permissions: []string{"invoice:write", "acme:read", "tugra:users:read", "acme:read"}},
	} {
		if err := CreateRole(ctx, pool, "acme", role); err != nil {
			t.Fatal(err)
		}
	}
	for _, role := range []string{"viewer", "manager", "acme-role", "manager"} {
		if err := AssignRole(ctx, pool, "acme", ada, role); err != nil {
			t.Fatal(err)
		}
	}
	got := access(t, pool, "acme", ada)
	if !slices.Equal(got.Roles, []string{"acme-role", "manager", "viewer"}) ||
		!slices.Equal(got.Permissions, []string{"acme:read", "invoice:write", "tugra:users:read"}) {
		t.Fatalf("got %+v", got)
	}

	if err := UpdateRole(ctx, pool, "acme", Role{ID: "manager", Name: "M", Permissions: []string{"invoice:write"}}); err != nil {
		t.Fatal(err)
	}
	if err := RemoveRole(ctx, pool, "acme", ada, "acme-role"); err != nil {
		t.Fatal(err)
	}
	if got := access(t, pool, "acme", ada); !slices.Equal(got.Permissions, []string{"invoice:write"}) {
		t.Errorf("after update and removal: %+v", got)
	}
	if err := DeletePermission(ctx, pool, "acme", "invoice:write"); err != nil {
		t.Fatal(err)
	}
	if got := access(t, pool, "acme", ada); len(got.Permissions) != 0 {
		t.Errorf("deleted permission remains: %+v", got)
	}
	if err := DeleteRole(ctx, pool, "acme", "manager"); err != nil {
		t.Fatal(err)
	}
	if got := access(t, pool, "acme", ada); !slices.Equal(got.Roles, []string{"viewer"}) {
		t.Errorf("deleted role remains: %+v", got)
	}
}

func TestRoleAndPermissionInput(t *testing.T) {
	pool, ada, _ := tenants(t)
	for _, name := range []string{"", "tugra:anything", "Invoice:read", "a b", "a,b", strings.Repeat("a", 129),
		// A dot segment is not a name: the path of the permission could not reach it, because clients and
		// servers resolve "." and ".." before the request is routed.
		".", ".."} {
		if err := CreatePermission(ctx, pool, "acme", name); !errors.Is(err, ErrInvalid) {
			t.Errorf("permission %q: %v", name, err)
		}
	}
	for _, id := range []string{"", "A", "a b", "-a", strings.Repeat("a", 65)} {
		if err := CreateRole(ctx, pool, "acme", Role{ID: id}); !errors.Is(err, ErrInvalid) {
			t.Errorf("role %q: %v", id, err)
		}
	}
	for _, name := range []string{"...", ".a", "..a", "a.", "a..", "-"} {
		if err := ValidatePermission(name); err != nil {
			t.Errorf("permission %q: %v", name, err)
		}
	}
	if err := CreatePermission(ctx, pool, "acme", "acme:read"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate permission: %v", err)
	}
	if err := CreateRole(ctx, pool, "acme", Role{ID: "acme-role"}); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate role: %v", err)
	}
	for name, p := range map[string]string{"unknown": "nope:read", "unknown management": "tugra:nope"} {
		err := CreateRole(ctx, pool, "acme", Role{ID: "x", Permissions: []string{p}})
		if err == nil {
			t.Errorf("%s permission accepted", name)
		}
	}
	if count(t, pool, "SELECT count(*) FROM roles WHERE id = 'x'") != 0 {
		t.Error("a rejected role was stored")
	}
	if err := SetState(ctx, pool, "acme", ada, "deleted"); err != nil {
		t.Fatal(err)
	}
	if err := AssignRole(ctx, pool, "acme", ada, "acme-role"); !errors.Is(err, ErrNotFound) {
		t.Errorf("assigned to a deleted user: %v", err)
	}
}

func TestDeletingAUserRemovesItsRoles(t *testing.T) {
	pool, ada, _ := tenants(t)
	if err := AssignRole(ctx, pool, "acme", ada, "acme-role"); err != nil {
		t.Fatal(err)
	}
	if err := SetState(ctx, pool, "acme", ada, "deleted"); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "SELECT count(*) FROM user_roles") != 0 {
		t.Error("role assignments remain")
	}
}

func TestNothingReachesAcrossTenants(t *testing.T) {
	pool, ada, other := tenants(t)
	if err := AssignRole(ctx, pool, "globex", other, "globex-role"); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"assign another tenant's role":       AssignRole(ctx, pool, "acme", ada, "globex-role"),
		"assign to another tenant's user":    AssignRole(ctx, pool, "acme", other, "acme-role"),
		"remove another tenant's role":       RemoveRole(ctx, pool, "acme", other, "globex-role"),
		"update another tenant's role":       UpdateRole(ctx, pool, "acme", Role{ID: "globex-role"}),
		"delete another tenant's role":       DeleteRole(ctx, pool, "acme", "globex-role"),
		"delete another tenant's permission": DeletePermission(ctx, pool, "acme", "globex:read"),
		"use another tenant's permission":    CreateRole(ctx, pool, "acme", Role{ID: "x", Permissions: []string{"globex:read"}}),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if _, err := UserAccess(ctx, pool, "acme", other); !errors.Is(err, ErrNotFound) {
		t.Errorf("read another tenant's user: %v", err)
	}
	if got := access(t, pool, "globex", other); !slices.Equal(got.Permissions, []string{"globex:read"}) {
		t.Errorf("globex was changed: %+v", got)
	}
}

// Every query has to name the tenant it works in, so that a new query cannot
// silently span tenants.
func TestEveryQueryIsScopedToATenant(t *testing.T) {
	files, err := filepath.Glob("../db/queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files: %v", err)
	}
	var raw []byte
	for _, file := range files {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, content...)
	}
	// These read the tenants table, where id is the tenant, or purge every tenant on purpose.
	unscoped := []string{"CreateTenant", "LockInitialAdmin", "LockTenant", "TenantExists", "TenantSettings", "TenantMFAPolicy", "TenantSecurityNotices", "TenantAccountPage", "TenantSuspiciousSignIn", "UpdateTenantSettings", "TenantBranding", "CountBackchannelLogouts",
		"ForgetSealedSuccessors", "DeleteExpiredRefreshTokens", "DeleteOldSessions", "EndExpiredSSOSessions", "DeleteOldSSOSessions", "FindPanelSession", "EndExpiredPanelSessions", "DeleteOldPanelSessions", "PurgeRateLimits", "PurgeAuditEvents", "PurgeOneTimeTokens", "PurgeSAMLAssertions", "PurgeLoginRequests", "PurgeAuthorizationCodes", "PurgeExpiredSigningKeys", "SigningKeysToReencrypt", "CountSigningKeysToReencrypt", "CountSigningKeysUnderUnknownKey", "CountSMTPPasswordsUnderUnknownKey", "CountEmailsUnderUnknownKey", "CountTOTPSecretsUnderUnknownKey", "LockedSMTPSettings", "CountSMTPPasswordsToReencrypt", "PurgeExpiredEmails", "PurgeDeletedUserEmails", "EmailsToReencrypt", "CountEmailsToReencrypt", "PurgeUnconfirmedTOTPFactors", "PurgeEnrolmentCodes", "PurgeDeletedUserTOTPFactors", "PurgeDeletedUserIdentities", "PasskeyRelyingParties", "TOTPSecretsToReencrypt", "CountTOTPSecretsToReencrypt", "GetTenant", "ListTenants", "LockConfig", "LockConfigShared", "RenameTenant", "GetConfigRevision", "SetConfigRevision", "OwnedConfigObjects", "OwnedConfigTenants", "LockedIdentityProviders", "CountIdentityProviderSecretsToReencrypt", "CountIdentityProviderSecretsUnderUnknownKey", "CountLDAPPasswordsToReencrypt", "CountLDAPPasswordsUnderUnknownKey", "PersonalAccessTokenByID", "TenantPersonalAccessTokenSettings", "PurgePhoneCodes", "PurgeExpiredSMS", "SMSToReencrypt", "CountSMSToReencrypt", "CountSMSUnderUnknownKey", "CountSMSSecretsToReencrypt", "CountSMSSecretsUnderUnknownKey", "AllowSAMLWrite", "PurgeSAMLSigningKeys", "SAMLActiveKeyEnd", "CountSAMLKeysToReencrypt", "CountSAMLKeysUnderUnknownKey"}
	for _, query := range strings.Split(string(raw), "-- name: ")[1:] {
		name, body, _ := strings.Cut(query, " ")
		if !slices.Contains(unscoped, name) && !strings.Contains(body, "tenant_id") {
			t.Errorf("query %s does not filter by tenant_id", name)
		}
	}
}
