package api_test

import (
	"encoding/json"
	"math/rand/v2"
	"regexp"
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
	re, err := regexp.Compile(d.Pattern)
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
					if len(p.Schema.Enum) != 2 || p.Schema.Enum[0] != idpstore.Google || p.Schema.Enum[1] != idpstore.Apple {
						t.Errorf("%s %s: {provider} has the enum %v", method, path, p.Schema.Enum)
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
