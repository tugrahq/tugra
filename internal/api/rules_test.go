package api_test

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/mail"
)

// A field of the document, found by the name of its schema and the property.
type described struct {
	Type      string `json:"type"`
	Pattern   string `json:"pattern"`
	MinLength *int   `json:"minLength"`
	MaxLength *int   `json:"maxLength"`
	MaxItems  *int   `json:"maxItems"`
	Minimum   *int64 `json:"minimum"`
	Maximum   *int64 `json:"maximum"`
	Format    string `json:"format"`
	Enum      []any  `json:"enum"`
	Items     *struct {
		Pattern   string `json:"pattern"`
		MaxLength *int   `json:"maxLength"`
		Enum      []any  `json:"enum"`
	} `json:"items"`
}

type openAPI struct {
	Paths map[string]map[string]struct {
		Parameters []struct {
			Name   string    `json:"name"`
			Schema described `json:"schema"`
		} `json:"parameters"`
	} `json:"paths"`
	Components struct {
		Schemas map[string]struct {
			Properties map[string]described `json:"properties"`
		} `json:"schemas"`
	} `json:"components"`
}

func document(t *testing.T) openAPI {
	t.Helper()
	raw, err := api.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var doc openAPI
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func property(t *testing.T, doc openAPI, schema, name string) described {
	t.Helper()
	p, ok := doc.Components.Schemas[schema].Properties[name]
	if !ok {
		t.Fatalf("%s.%s is not in the document", schema, name)
	}
	return p
}

var unicodeEscape = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// compile reads a pattern of the document (ECMA 262, with \uXXXX) as RE2.
func compile(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile(unicodeEscape.ReplaceAllString(pattern, `\x{$1}`))
}

func mustCompile(t *testing.T, pattern string) *regexp.Regexp {
	t.Helper()
	re, err := compile(pattern)
	if err != nil {
		t.Fatalf("the pattern %q is not valid: %v", pattern, err)
	}
	return re
}

// allows reports whether a value is valid by the schema: its pattern and its
// length in characters.
func (d described) allows(t *testing.T, s string) bool {
	t.Helper()
	n := utf8.RuneCountInString(s)
	if d.MinLength != nil && n < *d.MinLength || d.MaxLength != nil && n > *d.MaxLength {
		return false
	}
	if d.Pattern == "" {
		return true
	}
	re, err := compile(d.Pattern)
	if err != nil {
		t.Fatalf("the pattern %q is not valid: %v", d.Pattern, err)
	}
	return re.MatchString(s)
}

// corpus is text that is likely to find the edges of a rule.
func corpus(extra ...string) []string {
	rng := rand.New(rand.NewPCG(1, 2))
	alphabets := []string{
		"abcdefghijklmnopqrstuvwxyz0123456789",
		"ab09-_.:",
		"aB@ \t\n\x00\x1f\x7f\u0085 é€-_.:",
		"ab0-.@!#",
	}
	out := []string{"", "a", "-", "a-", "-a", "system", "tugra", "a b", "a@b", "a\x00b", "a\u0085b", "é", "\u200b", "ａ"}
	out = append(out, extra...)
	for i := 0; i < 30000; i++ {
		alphabet := []rune(alphabets[rng.IntN(len(alphabets))])
		n := rng.IntN(9)
		if rng.IntN(10) == 0 {
			n = 55 + rng.IntN(15)
		}
		var b strings.Builder
		for range n {
			b.WriteRune(alphabet[rng.IntN(len(alphabet))])
		}
		out = append(out, b.String())
	}
	for _, n := range []int{62, 63, 64, 65, 100, 127, 128, 129, 199, 200, 201, 254, 255, 256, 257} {
		out = append(out, strings.Repeat("a", n), "a"+strings.Repeat("b", n-2)+"a")
	}
	return out
}

// The rules of the document are what the checks of the code enforce. Where the
// rule says "exact", the document and the check accept the same values; where
// it does not, every value that the document allows is accepted by the check
// (the document may say less than the code accepts, never more).
func TestOpenAPIRulesAreWhatTheCodeChecks(t *testing.T) {
	doc := document(t)
	// What the server takes, and a format "email" would refuse (issue #380).
	lax := []string{"a@b", "ada@example.com", "a@b@c", "@a", "a@", "a b@c", "a@b c", "é@ü", "a\u00a0@b", "a＠b＠c", "a＠b", "a\u200b@b", "a@b\u3000c", "x@y.", ".@.", "a@b\x7f"}
	tests := []struct {
		name         string
		field        described
		accepts      func(string) bool
		exact        bool
		skipReserved bool
		extra        []string
	}{
		{name: "tenant id", field: property(t, doc, "tenantInput", "id"), accepts: func(s string) bool { return identity.TenantID(s) == nil }, exact: true, skipReserved: true},
		{name: "role id", field: property(t, doc, "roleInput", "id"), accepts: func(s string) bool { return directory.ValidateRole(directory.Role{ID: s}) == nil }, exact: true},
		{name: "role name", field: property(t, doc, "roleInput", "name"), accepts: func(s string) bool { return directory.ValidateRole(directory.Role{ID: "a", Name: s}) == nil }, exact: true},
		{name: "permission", field: property(t, doc, "permissionInput", "name"), accepts: func(s string) bool { return directory.ValidatePermission(s) == nil }, exact: true, extra: []string{"tugra:users:read", "tugra:x", "tugra", "tugr", "tugra:", "tug:a", "a:tugra:", "t", "tu", "ttugra:", ".", "..", "...", ".a", "..a", "a.", "a..", "-", ".:", "..-"}},
		{name: "username", field: property(t, doc, "createUserBody", "username"), accepts: func(s string) bool { _, err := identity.Username(s); return s == "" || err == nil }}, // an empty username is no username
		{name: "email", field: property(t, doc, "invitationInput", "email"), accepts: func(s string) bool { _, err := identity.Email(s); return err == nil }, extra: lax},
		{name: "user email", field: property(t, doc, "createUserBody", "email"), accepts: func(s string) bool { _, err := identity.Email(s); return s == "" || err == nil }, extra: lax}, // an empty email is no email
		{name: "idp client id", field: property(t, doc, "identityProviderInput", "client_id"), accepts: func(s string) bool {
			return idpstore.Validate(idpstore.Config{Provider: idpstore.Google, ClientID: s, ClientSecret: []byte("x")}) == nil
		}, exact: true, extra: []string{"1234-abc.apps.example", "com.example.services", strings.Repeat("a", 255), strings.Repeat("a", 256)}},
		{name: "idp apple id", field: property(t, doc, "identityProviderInput", "team_id"), accepts: func(s string) bool {
			// Left out is allowed by the schema, and refused for Apple by the code, which needs it.
			return s == "" || idpstore.Validate(idpstore.Config{Provider: idpstore.Apple, ClientID: "a.b", TeamID: s, KeyID: "KEY1234567"}) == nil
		}, exact: true, extra: []string{"TEAM123456", "ab09", strings.Repeat("A", 64), strings.Repeat("A", 65)}},
		{name: "idp client secret", field: property(t, doc, "identityProviderInput", "client_secret"), accepts: func(s string) bool {
			return idpstore.Validate(idpstore.Config{Provider: idpstore.Google, ClientID: "a.b", ClientSecret: []byte(s)}) == nil
		}, extra: []string{"GOCSPX-abc_def"}},
		{name: "smtp from", field: property(t, doc, "smtpInput", "from"), accepts: mail.ValidAddress, exact: true, extra: []string{"a@b.example", "no-reply@example.com", "a@b..c", "a@-b.c", strings.Repeat("a", 64) + "@x.y", strings.Repeat("a", 65) + "@x.y"}},
		{name: "smtp host", field: property(t, doc, "smtpInput", "host"), accepts: func(s string) bool {
			return mail.Settings{Host: s, Port: 587, Security: mail.STARTTLS, From: "a@example.com"}.Validate("acme") == nil
		}, extra: []string{"mail.example.com", "a_b.example", "x.y.z.example"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var allowed, accepted int
			for _, s := range corpus(tc.extra...) {
				if tc.skipReserved && s == "system" {
					continue
				}
				inDocument, byCode := tc.field.allows(t, s), tc.accepts(s)
				if inDocument {
					allowed++
				}
				if byCode {
					accepted++
				}
				if inDocument && !byCode {
					t.Errorf("the document allows %q and the code refuses it", s)
				}
				if tc.exact && byCode && !inDocument {
					t.Errorf("the code accepts %q and the document does not allow it", s)
				}
			}
			// A test that finds nothing to compare proves nothing.
			if allowed < 20 || accepted < 20 {
				t.Errorf("only %d values allowed by the document and %d by the code in the corpus", allowed, accepted)
			}
		})
	}
}

// A rule that is a number is the number of the code, which exports it.
func TestOpenAPILimitsAreTheLimitsOfTheCode(t *testing.T) {
	doc := document(t)
	ptr := func(p *int) int {
		if p == nil {
			return -1
		}
		return *p
	}
	for _, c := range []struct {
		schema, name string
		min, max     int
	}{
		{"createUserBody", "name", -1, directory.MaxName},
		{"createUserBody", "email", -1, identity.MaxEmail},
		{"createUserBody", "username", -1, identity.MaxUsername},
		{"createUserBody", "password", directory.MinPassword, directory.MaxPasswordBytes},
		{"createClientBody", "audience", -1, directory.MaxAudience},
		{"settingsBody", "page_title", -1, directory.MaxPageTitle},
		{"smtpInput", "from_name", -1, mail.MaxFromName},
		{"identityProviderInput", "client_id", 1, idpstore.MaxClientID},
		{"identityProviderInput", "client_secret", -1, idpstore.MaxClientSecret},
		{"identityProviderInput", "private_key", -1, idpstore.MaxPrivateKey},
		{"identityProviderInput", "team_id", -1, idpstore.MaxAppleID},
		{"identityProviderInput", "key_id", -1, idpstore.MaxAppleID},
	} {
		p := property(t, doc, c.schema, c.name)
		if ptr(p.MinLength) != c.min || ptr(p.MaxLength) != c.max {
			t.Errorf("%s.%s: length %d to %d, want %d to %d", c.schema, c.name, ptr(p.MinLength), ptr(p.MaxLength), c.min, c.max)
		}
	}
	if p := property(t, doc, "createClientBody", "redirect_uris"); ptr(p.MaxItems) != directory.MaxURIs || ptr(p.Items.MaxLength) != directory.MaxURI {
		t.Errorf("redirect_uris: %+v", p)
	}
	if p := property(t, doc, "settingsBody", "token_metadata_claims"); ptr(p.MaxItems) != directory.MaxMetadataKeys || ptr(p.Items.MaxLength) != directory.MaxMetadataKeyLength {
		t.Errorf("token_metadata_claims: %+v", p)
	}
	if p := property(t, doc, "settingsBody", "refresh_max_seconds"); *p.Minimum != directory.MinRefreshIdleSeconds || *p.Maximum != directory.MaxRefreshMaxSeconds {
		t.Errorf("refresh_max_seconds: %d to %d", *p.Minimum, *p.Maximum)
	}
	if p := property(t, doc, "invitationInput", "expires_in_seconds"); *p.Minimum != directory.MinInvitationSeconds || *p.Maximum != directory.MaxInvitationSeconds {
		t.Errorf("expires_in_seconds: %d to %d", *p.Minimum, *p.Maximum)
	}
	// What the code takes: a value at the limit passes, one over it does not.
	if _, err := identity.Email(strings.Repeat("a", identity.MaxEmail-2) + "@b"); err != nil {
		t.Errorf("an address of %d characters: %v", identity.MaxEmail, err)
	}
	if _, err := identity.Email(strings.Repeat("a", identity.MaxEmail-1) + "@b"); err == nil {
		t.Errorf("an address of %d characters is accepted", identity.MaxEmail+1)
	}
	if err := directory.ValidateRole(directory.Role{ID: "a", Name: strings.Repeat("é", directory.MaxName)}); err != nil {
		t.Errorf("a name at the limit: %v", err)
	}
	if err := directory.ValidateRole(directory.Role{ID: "a", Name: strings.Repeat("é", directory.MaxName+1)}); err == nil {
		t.Error("a name over the limit is accepted")
	}
	if err := directory.ValidatePermission(strings.Repeat("a", directory.MaxPermission)); err != nil {
		t.Errorf("a permission at the limit: %v", err)
	}
	if err := directory.ValidatePermission(strings.Repeat("a", directory.MaxPermission+1)); err == nil {
		t.Error("a permission over the limit is accepted")
	}
	if err := directory.ValidInvitationTTL(directory.MinInvitationTTL); err != nil {
		t.Error(err)
	}
}

// Every redirect URI that the document allows passes the check of the code.
func TestOpenAPIRedirectURIsPassTheCheck(t *testing.T) {
	doc := document(t)
	field := property(t, doc, "createClientBody", "redirect_uris")
	re := regexp.MustCompile(field.Items.Pattern)
	rng := rand.New(rand.NewPCG(3, 4))
	hosts := []string{"a", "app", "app.example.com", "a-b.c-d.example", "x.y.z.w.v", "localhost", "127.0.0.1", "-a", "a-", "a..b"}
	ports := []string{"", ":1", ":443", ":8080", ":9999", ":0", ":65536", ":99999"}
	paths := []string{"", "/", "/cb", "/a/b/c", "/cb?x=1", "/cb#f", "/a b", "/*", "/%2f", "/a_b-c.d~e"}
	var matched int
	for range 20000 {
		u := "https://" + hosts[rng.IntN(len(hosts))] + ports[rng.IntN(len(ports))] + paths[rng.IntN(len(paths))]
		if !re.MatchString(u) {
			continue
		}
		matched++
		if err := directory.ValidateRedirectURI(u); err != nil {
			t.Errorf("the document allows %q: %v", u, err)
		}
	}
	if matched < 100 {
		t.Errorf("only %d URIs matched", matched)
	}
	for _, s := range []string{"", "http://localhost/cb", "ftp://a/b"} {
		if re.MatchString(s) {
			t.Errorf("the document allows %q", s)
		}
	}
}

// The enums are the values that the code knows.
func TestOpenAPIEnumsAreTheValuesOfTheCode(t *testing.T) {
	doc := document(t)
	list := func(e []any) []string {
		out := make([]string, len(e))
		for i, v := range e {
			out[i] = v.(string)
		}
		return out
	}
	if got := list(property(t, doc, "createClientBody", "scopes").Items.Enum); strings.Join(got, " ") != strings.Join(directory.Scopes, " ") {
		t.Errorf("scopes %v", got)
	}
	if got := list(property(t, doc, "createClientBody", "grants").Items.Enum); strings.Join(got, " ") != strings.Join(directory.Grants, " ") {
		t.Errorf("grants %v", got)
	}
}

// The path parameters say what they are.
func TestOpenAPIPathParametersHaveRules(t *testing.T) {
	doc := document(t)
	want := map[string]string{
		"tenant": identity.TenantIDPattern, "role": directory.RoleIDPattern, "client": directory.RoleIDPattern,
		"permission": property(t, doc, "permissionInput", "name").Pattern,
	}
	seen := map[string]bool{}
	for path, methods := range doc.Paths {
		for method, op := range methods {
			for _, p := range op.Parameters {
				if pattern, ok := want[p.Name]; ok {
					seen[p.Name] = true
					if p.Schema.Pattern != pattern {
						t.Errorf("%s %s: {%s} has the pattern %q", method, path, p.Name, p.Schema.Pattern)
					}
				}
				if (p.Name == "user" || p.Name == "session" || p.Name == "identity") && p.Schema.Format != "uuid" {
					t.Errorf("%s %s: {%s} is not a uuid", method, path, p.Name)
				}
				if p.Name == "provider" {
					seen["provider"] = true
					if len(p.Schema.Enum) != 0 || p.Schema.Pattern == "" {
						t.Errorf("%s %s: {provider} has the enum %v and the pattern %q", method, path, p.Schema.Enum, p.Schema.Pattern)
					}
				}
				if p.Name == "slot" && len(p.Schema.Enum) != 2 {
					t.Errorf("%s %s: {slot} has no enum", method, path)
				}
			}
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("no path has {%s}", name)
		}
	}
	if !seen["provider"] {
		t.Error("no path has {provider}")
	}
}

// A schema of the document, as far as the keywords that the API uses.
func schemaAllows(t *testing.T, schema map[string]any, s string) bool {
	t.Helper()
	n := utf8.RuneCountInString(s)
	if v, ok := schema["minLength"].(float64); ok && float64(n) < v {
		return false
	}
	if v, ok := schema["maxLength"].(float64); ok && float64(n) > v {
		return false
	}
	if pattern, ok := schema["pattern"].(string); ok && !mustCompile(t, pattern).MatchString(s) {
		return false
	}
	if list, ok := schema["enum"].([]any); ok && !slices.Contains(list, any(s)) {
		return false
	}
	if not, ok := schema["not"].(map[string]any); ok && schemaAllows(t, not, s) {
		return false
	}
	if branches, ok := schema["anyOf"].([]any); ok {
		found := false
		for _, b := range branches {
			found = found || schemaAllows(t, b.(map[string]any), s)
		}
		if !found {
			return false
		}
	}
	return true
}

func rawDocument(t *testing.T) map[string]any {
	t.Helper()
	raw, err := api.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func at(t *testing.T, v any, keys ...string) map[string]any {
	t.Helper()
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("no %q in the document", k)
		}
		v = m[k]
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("%v is not an object", keys)
	}
	return m
}

func providerParameter(t *testing.T, doc map[string]any, path, method string) map[string]any {
	t.Helper()
	params, _ := at(t, doc, "paths", path, method)["parameters"].([]any)
	for _, p := range params {
		if p := p.(map[string]any); p["name"] == "provider" {
			return p["schema"].(map[string]any)
		}
	}
	t.Fatalf("%s %s has no {provider}", method, path)
	return nil
}

// {provider} allows every key that the server takes (a fixed name or a slug)
// and no other, and the test allows only a slug: a generic provider is the one
// with something to test (issue #380).
func TestOpenAPIProviderPathIsTheKeyOfTheCode(t *testing.T) {
	doc := rawDocument(t)
	keys := append(corpus("google", "apple", "microsoft", "github", "ldap", "oidc", "social", "callback", "test", "acme-sso", "a--b", "abc", "ab", "a-", "-a", "okta", "Okta", strings.Repeat("a", 32), strings.Repeat("a", 33)),
		"x1", "a1b", "my-saml-idp")
	const base = "/tenants/{tenant}/identity-providers/{provider}"
	for _, tc := range []struct {
		path, method string
		accepts      func(string) bool
	}{
		{base, "get", idpstore.ValidKey},
		{base, "put", idpstore.ValidKey},
		{base, "delete", idpstore.ValidKey},
		{base + "/test", "post", idpstore.Slug},
	} {
		schema := providerParameter(t, doc, tc.path, tc.method)
		var allowed int
		for _, k := range keys {
			got := schemaAllows(t, schema, k)
			if got {
				allowed++
			}
			if got != tc.accepts(k) {
				t.Errorf("%s %s: the document allows %q = %v, the code %v", tc.method, tc.path, k, got, tc.accepts(k))
			}
		}
		if allowed < 20 {
			t.Errorf("%s %s: only %d keys allowed", tc.method, tc.path, allowed)
		}
	}
	for _, k := range []string{"google", "apple", "microsoft", "github", "acme-sso"} {
		if !schemaAllows(t, providerParameter(t, doc, base, "put"), k) {
			t.Errorf("%q is not allowed", k)
		}
	}
	for _, k := range []string{"google", "apple", "microsoft", "github", "ldap", "test"} {
		if schemaAllows(t, providerParameter(t, doc, base+"/test", "post"), k) {
			t.Errorf("the test allows %q", k)
		}
	}
}

// The permissions of a role: any name of an application permission, and the
// permissions of Tugra (issue #381); nothing that the server refuses.
func TestOpenAPIRolePermissionsAreWhatTheCodeChecks(t *testing.T) {
	doc := rawDocument(t)
	extra := append([]string{"tugra:users:read", "tugra:users", "tugra:", "tugra:x", "tugra:audit:read", "users:read", "tugra:users:read ", "TUGRA:users:read", "orders:write", ".", ".."}, directory.ManagementPermissions...)
	for _, name := range []string{"roleInput", "updateRoleBody"} {
		item := at(t, doc, "components", "schemas", name, "properties", "permissions", "items")
		var allowed int
		for _, s := range corpus(extra...) {
			got := schemaAllows(t, item, s)
			if got {
				allowed++
			}
			if want := directory.ValidateRole(directory.Role{ID: "a", Permissions: []string{s}}) == nil; got != want {
				t.Errorf("%s: the document allows %q = %v, the code %v", name, s, got, want)
			}
		}
		if allowed < 20 {
			t.Errorf("%s: only %d values allowed", name, allowed)
		}
	}
}
