package api_test

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
)

var tokenPattern = regexp.MustCompile(`^tgt_pat_[a-z2-7]{16}_[a-z2-7]{52}$`)

const acmeSettings = "/tenants/acme/settings"

// settingsWith replaces the settings of acme, with the personal access token
// settings of extra.
func (f fixture) settingsWith(t *testing.T, extra map[string]any) {
	t.Helper()
	body := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
	for k, v := range extra {
		body[k] = v
	}
	f.expect(t, 200, f.root, "PUT", acmeSettings, body)
}

// tokenUser is a user of acme who manages users, with a bearer token for the
// management API as a user has after a sign-in.
func tokenUser(t *testing.T, f fixture) (bearer string, user directory.User) {
	t.Helper()
	return userToken(t, f, "acme", "tess@acme.example", "limited-role")
}

// makeToken makes a token for the user and returns its text and its id.
func (f fixture) makeToken(t *testing.T, bearer string, body map[string]any) (text, id string) {
	t.Helper()
	r := f.expect(t, 201, bearer, "POST", "/me/tokens", body)
	text, id = r.body["token"].(string), r.body["id"].(string)
	if !tokenPattern.MatchString(text) || !strings.Contains(text, "_"+id+"_") {
		t.Fatalf("token %q, id %q", text, id)
	}
	return text, id
}

func (f fixture) patEvents(t *testing.T) (out []string) {
	t.Helper()
	for _, e := range f.events(t, "acme") {
		if strings.HasPrefix(e.Action, "pat.") {
			out = append(out, e.Action+" "+e.Outcome)
		}
	}
	return out
}

func TestPersonalTokensAreOffByDefault(t *testing.T) {
	f := newFixture(t)
	bearer, _ := tokenUser(t, f)
	r := f.expect(t, 200, f.root, "GET", acmeSettings, nil)
	if r.body["personal_access_tokens"] != "off" || r.body["personal_access_token_max_days"] != float64(365) || r.body["personal_access_token_password_change"] != "revoke" {
		t.Errorf("defaults %s", r.raw)
	}
	f.expectError(t, 409, "conflict", bearer, "POST", "/me/tokens", map[string]any{"name": "ci", "scopes": []string{"openid"}})
	// A text that looks like a token is as invalid as any other.
	f.expectError(t, 401, "invalid_token", "tgt_pat_aaaaaaaaaaaaaaaa_"+strings.Repeat("a", 52), "GET", "/tenants/acme/users", nil)
}

func TestPersonalTokenSettings(t *testing.T) {
	f := newFixture(t)
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", acmeSettings, body(map[string]any{"personal_access_tokens": "maybe"}))
	f.expectError(t, 400, "invalid_request", f.root, "PUT", acmeSettings, body(map[string]any{"personal_access_token_max_days": 3651}))
	f.expectError(t, 400, "invalid_request", f.root, "PUT", acmeSettings, body(map[string]any{"personal_access_token_max_days": -1}))
	f.expectError(t, 400, "invalid_request", f.root, "PUT", acmeSettings, body(map[string]any{"personal_access_token_password_change": "ignore"}))
	r := f.expect(t, 200, f.root, "PUT", acmeSettings, body(map[string]any{"personal_access_tokens": "on", "personal_access_token_max_days": 0, "personal_access_token_password_change": "keep"}))
	if r.body["personal_access_tokens"] != "on" || r.body["personal_access_token_max_days"] != float64(0) || r.body["personal_access_token_password_change"] != "keep" {
		t.Errorf("answer %s", r.raw)
	}
	// A request that leaves them out keeps them, and says so; 0 is a value.
	r = f.expect(t, 200, f.root, "PUT", acmeSettings, body(nil))
	if r.body["personal_access_tokens"] != "on" || r.body["personal_access_token_max_days"] != float64(0) || r.body["personal_access_token_password_change"] != "keep" {
		t.Errorf("kept %s", r.raw)
	}
	got := f.expect(t, 200, f.root, "GET", acmeSettings, nil)
	if got.body["personal_access_token_max_days"] != float64(0) {
		t.Errorf("read %s", got.raw)
	}
	// The system realm has no tokens.
	f.expectError(t, 400, "invalid_request", f.system, "PUT", "/tenants/system/settings", body(map[string]any{"personal_access_tokens": "on"}))
}

func TestPersonalTokenIsShownOnceAndStoredAsAHash(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	text, id := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read"}})

	// Only the hash of the secret is in the database, and no text of the token.
	_, secret, _ := strings.Cut(strings.TrimPrefix(text, "tgt_pat_"), "_")
	var stored []byte
	if err := f.pool.QueryRow(ctx, `SELECT secret_hash FROM personal_access_tokens WHERE id = $1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(secret))
	if string(stored) != string(want[:]) {
		t.Errorf("stored hash %x, want %x", stored, want)
	}
	var rows string
	if err := f.pool.QueryRow(ctx, `SELECT t::text FROM personal_access_tokens t WHERE id = $1`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rows, secret) || strings.Contains(rows, text) {
		t.Errorf("the row holds the secret: %s", rows)
	}
	// Neither the list, nor the audit log, nor the user's view of it has it.
	list := f.expect(t, 200, bearer, "GET", "/me/tokens", nil)
	if strings.Contains(list.raw, secret) || len(items(list)) != 1 || items(list)[0]["id"] != id || items(list)[0]["expired"] != false {
		t.Errorf("list %s", list.raw)
	}
	admin := f.expect(t, 200, f.root, "GET", "/tenants/acme/users/"+directory.UUIDString(user.ID)+"/tokens", nil)
	if strings.Contains(admin.raw, secret) || len(items(admin)) != 1 {
		t.Errorf("admin list %s", admin.raw)
	}
	if dump := f.auditDump(t); strings.Contains(dump, secret) {
		t.Errorf("the audit log holds the secret")
	}
	if got := f.patEvents(t); !slices.Equal(got, []string{"pat.create success"}) {
		t.Errorf("events %v", got)
	}
}

func TestPersonalTokenWorksAtTheManagementAPIWithItsScopes(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	text, id := f.makeToken(t, bearer, map[string]any{"name": "reader", "scopes": []string{"tugra:users:read"}})

	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	// The user may write users, the token has no such scope.
	f.expectError(t, 403, "insufficient_permission", text, "POST", "/tenants/acme/users", map[string]any{"email": "x@acme.example"})
	f.expectError(t, 403, "insufficient_permission", text, "GET", "/tenants/acme/roles", nil)
	// /me says what the token is and what it may do.
	me := f.expect(t, 200, text, "GET", "/me", nil)
	if me.body["token"] != id || me.body["type"] != "user" || me.body["system"] != false || me.body["subject"] != directory.UUIDString(user.ID) {
		t.Errorf("/me %s", me.raw)
	}
	if got := me.body["permissions"].([]any); len(got) != 1 || got[0] != "tugra:users:read" {
		t.Errorf("permissions %v", got)
	}
	// Another tenant, the instance and a path without a tenant are out of reach.
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants/globex/users", nil)
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants", nil)
	// A change that the token makes is audited with the token that made it.
	wide, _ := f.makeToken(t, bearer, map[string]any{"name": "writer", "scopes": []string{"tugra:users:write"}})
	f.expect(t, 201, wide, "POST", "/tenants/acme/users", map[string]any{"email": "made@acme.example"})
	found := false
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.create" && e.Actor.ID == directory.UUIDString(user.ID) {
			found = strings.Contains(fmt.Sprint(e.Details), "pat")
		}
	}
	if !found {
		t.Errorf("the audit event of the change does not say that a token made it")
	}
}

func TestPersonalTokenNeverHasMoreThanItsUser(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	// A scope that the user does not hold cannot be put on a token.
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "greedy", "scopes": []string{"tugra:settings:write"}})
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "greedy", "scopes": []string{"nonsense"}})
	text, _ := f.makeToken(t, bearer, map[string]any{"name": "both", "scopes": []string{"tugra:users:read", "tugra:users:write"}})
	f.expect(t, 201, text, "POST", "/tenants/acme/users", map[string]any{"email": "one@acme.example"})
	// The role goes away from the user, and the token loses what it gave.
	must(t, directory.RemoveRole(ctx, f.pool, "acme", user.ID, "limited-role"))
	f.expectError(t, 403, "insufficient_permission", text, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 403, "insufficient_permission", text, "POST", "/tenants/acme/users", map[string]any{"email": "two@acme.example"})
	// Give it back through a role that holds only the read permission.
	must(t, directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "reader", Permissions: []string{"tugra:users:read"}}))
	must(t, directory.AssignRole(ctx, f.pool, "acme", user.ID, "reader"))
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 403, "insufficient_permission", text, "POST", "/tenants/acme/users", map[string]any{"email": "three@acme.example"})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPersonalTokenExpiry(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	scopes := []string{"tugra:users:read"}
	expiry := func(r reply) time.Duration {
		at, err := time.Parse(time.RFC3339, r.body["expires_at"].(string))
		if err != nil {
			t.Fatalf("expires_at in %s", r.raw)
		}
		return time.Until(at).Round(time.Hour)
	}
	// 90 days when left out, as asked when given.
	if got := expiry(f.expect(t, 201, bearer, "POST", "/me/tokens", map[string]any{"name": "default", "scopes": scopes})); got != 90*24*time.Hour {
		t.Errorf("default expiry %v", got)
	}
	if got := expiry(f.expect(t, 201, bearer, "POST", "/me/tokens", map[string]any{"name": "week", "scopes": scopes, "expires_in_days": 7})); got != 7*24*time.Hour {
		t.Errorf("7 days: %v", got)
	}
	// The maximum is 365 days unless the tenant says otherwise, and never is refused.
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "long", "scopes": scopes, "expires_in_days": 366})
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "zero", "scopes": scopes, "expires_in_days": 0})
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "never", "scopes": scopes, "never_expires": true})
	// A shorter maximum also shortens the default.
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on", "personal_access_token_max_days": 30})
	if got := expiry(f.expect(t, 201, bearer, "POST", "/me/tokens", map[string]any{"name": "short", "scopes": scopes})); got != 30*24*time.Hour {
		t.Errorf("default under a maximum of 30 days: %v", got)
	}
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "long", "scopes": scopes, "expires_in_days": 31})
	// A tenant without a maximum allows a token that never expires.
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on", "personal_access_token_max_days": 0})
	forever := f.expect(t, 201, bearer, "POST", "/me/tokens", map[string]any{"name": "forever", "scopes": scopes, "never_expires": true})
	if _, has := forever.body["expires_at"]; has {
		t.Errorf("a token that never expires has an expiry: %s", forever.raw)
	}
	f.expectError(t, 400, "invalid_request", bearer, "POST", "/me/tokens", map[string]any{"name": "both", "scopes": scopes, "never_expires": true, "expires_in_days": 5})

	// A token that has expired is refused, and says so in the list.
	text, id := f.makeToken(t, bearer, map[string]any{"name": "soon", "scopes": scopes, "expires_in_days": 1})
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	if _, err := f.pool.Exec(ctx, `UPDATE personal_access_tokens SET expires_at = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants/acme/users", nil)
	for _, item := range items(f.expect(t, 200, bearer, "GET", "/me/tokens", nil)) {
		if item["id"] == id && item["expired"] != true {
			t.Errorf("the list says the expired token is valid: %v", item)
		}
	}
}

func TestPersonalTokenRevocation(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	uid := directory.UUIDString(user.ID)
	scopes := []string{"tugra:users:read"}
	own, ownID := f.makeToken(t, bearer, map[string]any{"name": "own", "scopes": scopes})
	other, otherID := f.makeToken(t, bearer, map[string]any{"name": "other", "scopes": scopes})
	third, _ := f.makeToken(t, bearer, map[string]any{"name": "third", "scopes": scopes})

	// The user revokes a token on their own.
	f.expect(t, 204, bearer, "DELETE", "/me/tokens/"+ownID, nil)
	f.expectError(t, 401, "invalid_token", own, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 404, "not_found", bearer, "DELETE", "/me/tokens/"+ownID, nil)
	// An administrator revokes another.
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/users/"+uid+"/tokens/"+otherID, nil)
	f.expectError(t, 401, "invalid_token", other, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 403, "insufficient_permission", f.readonly, "DELETE", "/tenants/acme/users/"+uid+"/tokens/"+otherID, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", "/tenants/acme/users/"+uid+"/tokens/"+otherID, nil)
	// Another user's token is not reachable through the path of this user's id.
	f.expect(t, 200, third, "GET", "/tenants/acme/users", nil)
	if got := f.patEvents(t); !slices.Contains(got, "pat.revoke success") {
		t.Errorf("events %v", got)
	}

	// A suspended user has no tokens, and a user who is active again has none back.
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+uid+"/state", map[string]any{"state": "suspended"})
	f.expectError(t, 401, "invalid_token", third, "GET", "/tenants/acme/users", nil)
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+uid+"/state", map[string]any{"state": "active"})
	f.expectError(t, 401, "invalid_token", third, "GET", "/tenants/acme/users", nil)
	if n := countTokens(t, f, user.ID); n != 0 {
		t.Errorf("%d tokens are left", n)
	}
}

func countTokens(t *testing.T, f fixture, user pgtype.UUID) (n int) {
	t.Helper()
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM personal_access_tokens WHERE user_id = $1`, user).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPersonalTokenOfADeletedUserAndOfAUserThatIsNotActive(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	text, _ := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read"}})
	// The state changes behind the back of the revocation, as a replica of the
	// previous release would: the check at the call still refuses the token.
	if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE id = $1`, user.ID); err != nil {
		t.Fatal(err)
	}
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants/acme/users", nil)
	if _, err := f.pool.Exec(ctx, `UPDATE users SET state = 'active' WHERE id = $1`, user.ID); err != nil {
		t.Fatal(err)
	}
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/users/"+directory.UUIDString(user.ID), nil)
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants/acme/users", nil)
	if n := countTokens(t, f, user.ID); n != 0 {
		t.Errorf("%d tokens of a deleted user", n)
	}
}

func TestPersonalTokenFollowsTheSettingOfTheTenant(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	text, _ := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read"}})
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	// Turning the setting off stops every token at once; turning it on again
	// brings them back, as they were not deleted.
	f.settingsWith(t, map[string]any{"personal_access_tokens": "off"})
	f.expectError(t, 401, "invalid_token", text, "GET", "/tenants/acme/users", nil)
	f.expectError(t, 409, "conflict", bearer, "POST", "/me/tokens", map[string]any{"name": "again", "scopes": []string{"openid"}})
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
}

func TestPasswordChangeRevokesTokensUnlessTheTenantKeepsThem(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on", "personal_access_token_password_change": "keep"})
	bearer, user := tokenUser(t, f)
	uid := directory.UUIDString(user.ID)
	scopes := []string{"tugra:users:read"}
	// The setting keep leaves them.
	kept, _ := f.makeToken(t, bearer, map[string]any{"name": "b", "scopes": scopes})
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+uid+"/password", map[string]any{"password": "yet another long password"})
	f.expect(t, 200, kept, "GET", "/tenants/acme/users", nil)
	// The default takes them away. The password change ends the sessions too, so
	// the token is made again by the row of the database.
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on", "personal_access_token_password_change": "revoke"})
	f.expect(t, 204, f.root, "PUT", "/tenants/acme/users/"+uid+"/password", map[string]any{"password": "another long password"})
	f.expectError(t, 401, "invalid_token", kept, "GET", "/tenants/acme/users", nil)
	if n := countTokens(t, f, user.ID); n != 0 {
		t.Errorf("%d tokens are left", n)
	}
}

func TestPersonalTokenIsNotForManagingTokens(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	text, _ := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read", "openid"}})
	// A token cannot make, list or revoke tokens: it would outlive its own expiry.
	for _, call := range [][2]string{{"POST", "/me/tokens"}, {"GET", "/me/tokens"}, {"DELETE", "/me/tokens/aaaaaaaaaaaaaaaa"}} {
		var body any
		if call[0] == "POST" {
			body = map[string]any{"name": "child", "scopes": []string{"openid"}}
		}
		f.expectError(t, 403, "insufficient_permission", text, call[0], call[1], body)
	}
	// Nor can a client, or a user of the system realm.
	f.expectError(t, 403, "insufficient_permission", f.root, "GET", "/me/tokens", nil)
	f.expectError(t, 403, "insufficient_permission", f.system, "GET", "/me/tokens", nil)
	must(t, directory.CreateRole(ctx, f.pool, directory.SystemTenant, directory.Role{ID: "ops", Permissions: []string{"tugra:users:read"}}))
	admin, _ := userToken(t, f, directory.SystemTenant, "root@system.example", "ops")
	f.expectError(t, 403, "insufficient_permission", admin, "POST", "/me/tokens", map[string]any{"name": "x", "scopes": []string{"openid"}})
	// There is no way in without a token.
	f.expectError(t, 401, "invalid_token", "", "GET", "/me/tokens", nil)
}

func TestPersonalTokenRejectsABadRequest(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	// A duplicate scope is one scope.
	r := f.expect(t, 201, bearer, "POST", "/me/tokens", map[string]any{"name": "dup", "scopes": []string{"openid", "openid"}})
	if got := r.body["scopes"].([]any); len(got) != 1 {
		t.Errorf("scopes %v", got)
	}
	// The limit of 10 an hour is not what is tested here.
	for name, body := range map[string]map[string]any{
		"no name":          {"scopes": []string{"openid"}},
		"empty name":       {"name": "", "scopes": []string{"openid"}},
		"long name":        {"name": strings.Repeat("n", 101), "scopes": []string{"openid"}},
		"control in name":  {"name": "a\x00b", "scopes": []string{"openid"}},
		"no scopes":        {"name": "n"},
		"empty scopes":     {"name": "n", "scopes": []string{}},
		"unknown field":    {"name": "n", "scopes": []string{"openid"}, "admin": true},
		"too many scopes":  {"name": "n", "scopes": slices.Repeat([]string{"openid"}, 101)},
		"padded name":      {"name": " n", "scopes": []string{"openid"}},
		"unknown scope":    {"name": "n", "scopes": []string{"offline_access"}},
		"permission shape": {"name": "n", "scopes": []string{"tugra:users:read\n"}},
	} {
		if _, err := f.pool.Exec(ctx, `DELETE FROM rate_limits`); err != nil {
			t.Fatal(err)
		}
		if r := f.do(t, bearer, "POST", "/me/tokens", body); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
}

func TestPersonalTokenCountIsLimited(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	for i := range directory.MaxPersonalTokensPerUser {
		// Insert directly: making them through the API would meet the rate limit.
		if _, err := f.pool.Exec(ctx, `INSERT INTO personal_access_tokens (id, tenant_id, user_id, name, secret_hash, scopes) VALUES ($1, 'acme', $2, 'bulk', $3, '{openid}')`,
			bulkID(i), user.ID, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	f.expectError(t, 409, "conflict", bearer, "POST", "/me/tokens", map[string]any{"name": "one too many", "scopes": []string{"openid"}})
}

func TestPersonalTokenCreationIsRateLimited(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	limited := false
	for i := range 12 {
		r := f.do(t, bearer, "POST", "/me/tokens", map[string]any{"name": fmt.Sprintf("t%d", i), "scopes": []string{"openid"}})
		if r.status == 429 {
			limited = r.body["error"] == "rate_limited" && r.header.Get("Retry-After") != ""
			break
		}
		if r.status != 201 {
			t.Fatalf("%d %s", r.status, r.raw)
		}
	}
	if !limited {
		t.Error("making tokens is not limited")
	}
}

func TestWrongPersonalTokensAreCountedAndLimited(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, _ := tokenUser(t, f)
	text, id := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read"}})
	wrong := "tgt_pat_" + id + "_" + strings.Repeat("a", 52)
	// The id is right and the secret is not: a failure that is audited, as the
	// token is known.
	f.expectError(t, 401, "invalid_token", wrong, "GET", "/tenants/acme/users", nil)
	failures := 0
	for _, e := range f.patEvents(t) {
		if e == "pat.use failure" {
			failures++
		}
	}
	if failures != 1 {
		t.Errorf("%d failure events, want 1: %v", failures, f.patEvents(t))
	}
	// The event names the token by the id the database holds, and it carries
	// nothing of the secret that came in the header.
	for _, e := range f.events(t, "acme") {
		if e.Action == "pat.use" && e.Outcome == "failure" && (e.Target.ID != id || strings.Contains(fmt.Sprint(e), strings.Repeat("a", 52))) {
			t.Errorf("event %+v", e)
		}
	}
	// An id that no token has is not written to the log, so that nobody can fill it.
	f.expectError(t, 401, "invalid_token", "tgt_pat_"+strings.Repeat("b", 16)+"_"+strings.Repeat("a", 52), "GET", "/tenants/acme/users", nil)
	if got := len(f.patEvents(t)); got != 2 { // the creation and the one failure
		t.Errorf("events %v", f.patEvents(t))
	}
	// Past the limit of the token the answer is 429, and the right secret works
	// still: only failures are counted.
	limited := false
	for range 15 {
		r := f.do(t, wrong, "GET", "/tenants/acme/users", nil)
		if r.status == 429 {
			limited = r.body["error"] == "rate_limited" && r.header.Get("Retry-After") != ""
			break
		}
	}
	if !limited {
		t.Error("failures are not limited")
	}
	f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
}

func TestFirstUseOfAPersonalTokenIsAuditedOnce(t *testing.T) {
	f := newFixture(t)
	f.settingsWith(t, map[string]any{"personal_access_tokens": "on"})
	bearer, user := tokenUser(t, f)
	text, id := f.makeToken(t, bearer, map[string]any{"name": "ci", "scopes": []string{"tugra:users:read"}})
	if items(f.expect(t, 200, bearer, "GET", "/me/tokens", nil))[0]["last_used_at"] != nil {
		t.Error("a token that was never used says when")
	}
	for range 3 {
		f.expect(t, 200, text, "GET", "/tenants/acme/users", nil)
	}
	uses := 0
	for _, e := range f.events(t, "acme") {
		if e.Action == "pat.use" && e.Outcome == "success" {
			uses++
			if e.Target.ID != id || e.Actor.ID != directory.UUIDString(user.ID) {
				t.Errorf("event %+v", e)
			}
		}
	}
	if uses != 1 {
		t.Errorf("%d first-use events, want 1", uses)
	}
	got := items(f.expect(t, 200, bearer, "GET", "/me/tokens", nil))[0]
	if got["last_used_at"] == nil || got["last_used_ip"] != "127.0.0.1" {
		t.Errorf("last use %v", got)
	}
}

// bulkID is a made-up token id, different for each i below 1024.
func bulkID(i int) string {
	const digits = "abcdefghijklmnopqrstuvwxyz234567"
	return "bulkbulkbulkbu" + string(digits[i/32]) + string(digits[i%32])
}
