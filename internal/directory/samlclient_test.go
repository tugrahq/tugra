package directory

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func samlSP(id string) SAMLClient {
	return SAMLClient{ID: id, Name: "Wiki", EntityID: "https://" + id + ".example/sp", ACSURLs: []string{"https://" + id + ".example/acs"}}
}

func TestSAMLClientLifecycleAndFailClosed(t *testing.T) {
	pool, _, _ := tenants(t)
	if err := CreateRole(ctx, pool, "acme", Role{ID: "staff"}); err != nil {
		t.Fatal(err)
	}
	sp := samlSP("wiki")
	sp.RequiredRoles = []string{"staff"}
	sp.Attributes = []SAMLAttribute{{Source: AttrEmail, Name: "mail"}}
	if err := CreateSAMLClient(ctx, pool, "acme", sp, SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := CreateSAMLClient(ctx, pool, "acme", sp, SAMLOptions{}); !errors.Is(err, ErrExists) {
		t.Errorf("a second client with the same id: %v", err)
	}
	other := samlSP("other")
	other.EntityID = sp.EntityID
	if err := CreateSAMLClient(ctx, pool, "acme", other, SAMLOptions{}); !errors.Is(err, ErrExists) {
		t.Errorf("a second client with the same entity id: %v", err)
	}
	got, err := GetSAMLClient(ctx, pool, "acme", "wiki")
	if err != nil || got.NameIDFormat != NameIDPersistent || got.Sign != SignAssertion || got.DefaultACS != sp.ACSURLs[0] ||
		got.SessionSeconds != DefaultSAMLSessionSeconds || len(got.Attributes) != 1 || got.Attributes[0].Format != "basic" {
		t.Fatalf("%+v %v", got, err)
	}
	// Every OAuth read refuses it.
	if _, err := GetClient(ctx, pool, "acme", "wiki"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetClient: %v", err)
	}
	if _, err := AuthenticateClient(ctx, pool, "acme", "wiki", NewSecret()); err == nil {
		t.Error("a SAML client authenticated")
	}
	if _, err := AddClientSecret(ctx, pool, "acme", "wiki", NewSecret()); !errors.Is(err, ErrNotFound) {
		t.Errorf("a secret for a SAML client: %v", err)
	}
	if err := AssignClientRole(ctx, pool, "acme", "wiki", "staff"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a role for a SAML client: %v", err)
	}
	if err := UpdateClient(ctx, pool, "acme", Client{ID: "wiki", Name: "x"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("UpdateClient: %v", err)
	}
	if err := DeleteClient(ctx, pool, "acme", "wiki"); !errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteClient: %v", err)
	}
	// An OpenID Connect client cannot name it as its login client.
	if err := CreateClient(ctx, pool, "acme", Client{ID: "app", LoginURL: "https://login.example/", LoginClient: "wiki",
		Grants: []string{GrantAuthorizationCode}, RedirectURIs: []string{"https://app.example/cb"}}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a SAML login client: %v", err)
	}
	any, err := GetClientAnyKind(ctx, pool, "acme", "wiki")
	if err != nil || any.Kind != KindSAML || len(any.Grants) != 0 || any.Public {
		t.Fatalf("%+v %v", any, err)
	}
	all, err := ListClients(ctx, pool, "acme", "", 10)
	if err != nil || len(all) != 1 || all[0].Kind != KindSAML {
		t.Errorf("%+v %v", all, err)
	}
	// Update and delete through the SAML store.
	got.Name, got.Disabled = "Wiki 2", true
	if err := UpdateSAMLClient(ctx, pool, "acme", got, SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	if again, _ := GetSAMLClient(ctx, pool, "acme", "wiki"); again.Name != "Wiki 2" || !again.Disabled {
		t.Errorf("%+v", again)
	}
	list, err := ListSAMLClients(ctx, pool, "acme", "", 10)
	if err != nil || len(list) != 1 {
		t.Errorf("%+v %v", list, err)
	}
	if err := DeleteSAMLClient(ctx, pool, "acme", "wiki"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetSAMLClient(ctx, pool, "acme", "wiki"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
}

// The trigger is what keeps the previous release from editing or deleting a
// SAML client: its statements do not set tugra.saml_write.
func TestSAMLClientRowIsGuardedAgainstOtherWriters(t *testing.T) {
	pool, _, _ := tenants(t)
	if err := CreateSAMLClient(ctx, pool, "acme", samlSP("wiki"), SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
		`UPDATE clients SET name = 'x', disabled = true, grants = '{}', updated_at = now() WHERE tenant_id = 'acme' AND id = 'wiki'`,
		`DELETE FROM clients WHERE tenant_id = 'acme' AND id = 'wiki'`,
		`UPDATE clients SET kind = 'oidc' WHERE tenant_id = 'acme' AND id = 'wiki'`,
	} {
		if _, err := pool.Exec(ctx, stmt); err == nil {
			t.Errorf("accepted: %s", stmt)
		}
	}
	// The constraint: a SAML client has no grants and is not public.
	if _, err := pool.Exec(ctx, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled, kind)
		VALUES ('acme', 'bad', '', false, '{client_credentials}', false, '', false, 'saml')`); err == nil {
		t.Error("a SAML client with a grant was accepted")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO clients (tenant_id, id, name, public, grants, management_api, audience, disabled, kind, scopes)
		VALUES ('acme', 'bad', '', false, '{}', false, '', false, 'saml', '{openid}')`); err == nil {
		t.Error("a SAML client with a scope was accepted")
	}
	if got, err := GetSAMLClient(ctx, pool, "acme", "wiki"); err != nil || got.Name != "Wiki" {
		t.Errorf("%+v %v", got, err)
	}
}

func TestSAMLClientValidation(t *testing.T) {
	pool, _, _ := tenants(t)
	bad := map[string]func(*SAMLClient){
		"http acs":  func(c *SAMLClient) { c.ACSURLs = []string{"http://wiki.example/acs"} },
		"fragment":  func(c *SAMLClient) { c.ACSURLs = []string{"https://wiki.example/acs#x"} },
		"user info": func(c *SAMLClient) { c.ACSURLs = []string{"https://u:p@wiki.example/acs"} },
		"six acs": func(c *SAMLClient) {
			c.ACSURLs = []string{"https://a/1", "https://a/2", "https://a/3", "https://a/4", "https://a/5", "https://a/6"}
		},
		"default not in":     func(c *SAMLClient) { c.DefaultACS = "https://elsewhere.example/acs" },
		"entity space":       func(c *SAMLClient) { c.EntityID = "a b" },
		"entity control":     func(c *SAMLClient) { c.EntityID = "a\x00b" },
		"name id":            func(c *SAMLClient) { c.NameIDFormat = "transient" },
		"sign":               func(c *SAMLClient) { c.Sign = "none" },
		"attribute source":   func(c *SAMLClient) { c.Attributes = []SAMLAttribute{{Source: "password", Name: "x"}} },
		"attribute nameless": func(c *SAMLClient) { c.Attributes = []SAMLAttribute{{Source: AttrEmail}} },
		"signed no cert":     func(c *SAMLClient) { c.RequireSignedRequests = true },
		"session short":      func(c *SAMLClient) { c.SessionSeconds = 10 },
		"unknown role":       func(c *SAMLClient) { c.RequiredRoles = []string{"nobody"} },
		"bad id":             func(c *SAMLClient) { c.ID = "Wiki!" },
	}
	for name, mutate := range bad {
		c := samlSP("wiki")
		mutate(&c)
		if err := CreateSAMLClient(ctx, pool, "acme", c, SAMLOptions{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	local := samlSP("local")
	local.ACSURLs = []string{"http://127.0.0.1:8080/acs"}
	if err := CreateSAMLClient(ctx, pool, "acme", local, SAMLOptions{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("loopback http without the flag: %v", err)
	}
	if err := CreateSAMLClient(ctx, pool, "acme", local, SAMLOptions{AllowLoopbackHTTP: true}); err != nil {
		t.Errorf("loopback http with the flag: %v", err)
	}
	if err := CreateSAMLClient(ctx, pool, SystemTenant, samlSP("x"), SAMLOptions{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("system realm: %v", err)
	}
}

func TestSAMLClientLimit(t *testing.T) {
	pool, _, _ := tenants(t)
	for i := range MaxSAMLClients {
		id := "sp" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		if err := CreateSAMLClient(ctx, pool, "acme", samlSP(id), SAMLOptions{}); err != nil {
			t.Fatal(i, err)
		}
	}
	if err := CreateSAMLClient(ctx, pool, "acme", samlSP("one-more"), SAMLOptions{}); !errors.Is(err, ErrTooManySAMLClients) {
		t.Errorf("%v", err)
	}
}

// Every read of the clients table is on the list below, and says what it does
// about the kind. A new read has to be added here on purpose, so that a path of
// OAuth cannot start to serve a SAML client without a person deciding it.
func TestOnlyListedQueriesReadClients(t *testing.T) {
	allowed := map[string]string{
		// The OAuth paths filter kind = 'oidc' in SQL.
		"GetClient": "oidc", "ClientIsPublic": "oidc", "LockClient": "oidc", "UpdateClient": "oidc", "DeleteClient": "oidc",
		"ClientRedirectURIs": "oidc", "HasPublicCodeClients": "oidc",
		// The management API reads every kind: the one generic reader and the list.
		"GetClientAnyKind": "any", "ListClients": "any",
		// Not a read of a client's data: a count of the login_client references, and the SAML store.
		"ClientIsLoginClient": "any", "CreateClient": "insert",
		"CreateSAMLClientRow": "insert", "UpdateSAMLClientRow": "saml", "DeleteSAMLClientRow": "saml", "GetSAMLClient": "saml",
		"ListSAMLClients": "saml", "CountSAMLClients": "saml",
		// The name of the clients that a user consented to; only OpenID clients
		// can require consent.
		"ListConsents": "oidc",
	}
	files, err := filepath.Glob("../db/queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("no queries", err)
	}
	table := regexp.MustCompile(`(?i)\b(from|join|update|into)\s+clients\b`)
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, q := range strings.Split(string(raw), "-- name: ")[1:] {
			name, body, _ := strings.Cut(q, " ")
			if !table.MatchString(body) {
				continue
			}
			kind, ok := allowed[name]
			if !ok {
				t.Errorf("%s: query %s reads the clients table and is not on the list", f, name)
				continue
			}
			if (kind == "oidc" && !strings.Contains(body, "kind = 'oidc'")) || (kind == "saml" && !strings.Contains(body, "kind = 'saml'")) {
				t.Errorf("%s: query %s has to filter on its kind", f, name)
			}
		}
	}
	// SQL in Go code is not allowed to touch the table at all, apart from tests and the generated code.
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, "/dbgen/") {
			return err
		}
		raw, _ := os.ReadFile(path)
		if table.Match(raw) {
			t.Errorf("%s has SQL on the clients table: use a query of internal/db/queries and list it above", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A database that is gone makes every operation fail with an error, never with
// a value that looks like an answer.
func TestSAMLClientStoreWithAClosedDatabase(t *testing.T) {
	pool, _, _ := tenants(t)
	sp := samlSP("wiki")
	if err := CreateSAMLClient(ctx, pool, "acme", sp, SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	sp.RequiredRoles = []string{"staff"}
	if err := CreateSAMLClient(ctx, pool, "acme", samlSP("b"), SAMLOptions{}); err == nil {
		t.Error("create")
	}
	if err := CreateSAMLClient(ctx, pool, "acme", sp, SAMLOptions{}); err == nil {
		t.Error("create with roles")
	}
	if err := UpdateSAMLClient(ctx, pool, "acme", samlSP("wiki"), SAMLOptions{}); err == nil {
		t.Error("update")
	}
	if err := UpdateSAMLClient(ctx, pool, "acme", sp, SAMLOptions{}); err == nil {
		t.Error("update with roles")
	}
	if err := DeleteSAMLClient(ctx, pool, "acme", "wiki"); err == nil {
		t.Error("delete")
	}
	if _, err := GetSAMLClient(ctx, pool, "acme", "wiki"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("get: %v", err)
	}
	if _, err := ListSAMLClients(ctx, pool, "acme", "", 10); err == nil {
		t.Error("list")
	}
	if _, err := GetClientAnyKind(ctx, pool, "acme", "wiki"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("get any kind: %v", err)
	}
}

func TestSAMLClientValidationErrors(t *testing.T) {
	good := samlSP("wiki")
	bad := map[string]func(*SAMLClient){
		"no entity id":   func(c *SAMLClient) { c.EntityID = "" },
		"no acs":         func(c *SAMLClient) { c.ACSURLs = nil },
		"default not in": func(c *SAMLClient) { c.DefaultACS = "https://x.example/other" },
		"too many acs": func(c *SAMLClient) {
			c.ACSURLs = []string{"https://a/1", "https://a/2", "https://a/3", "https://a/4", "https://a/5", "https://a/6"}
		},
		"http acs":          func(c *SAMLClient) { c.ACSURLs = []string{"http://wiki.example/acs"} },
		"bad name id":       func(c *SAMLClient) { c.NameIDFormat = "x" },
		"bad sign":          func(c *SAMLClient) { c.Sign = "x" },
		"bad session":       func(c *SAMLClient) { c.SessionSeconds = 1 },
		"bad attribute":     func(c *SAMLClient) { c.Attributes = []SAMLAttribute{{Source: "nope", Name: "x"}} },
		"attribute no name": func(c *SAMLClient) { c.Attributes = []SAMLAttribute{{Source: AttrEmail}} },
		"bad format":        func(c *SAMLClient) { c.Attributes = []SAMLAttribute{{Source: AttrEmail, Name: "x", Format: "z"}} },
		"bad certificate":   func(c *SAMLClient) { c.Certificates = []string{"not base64 !!"} },
		"signed no cert":    func(c *SAMLClient) { c.RequireSignedRequests = true },
		"too many roles":    func(c *SAMLClient) { c.RequiredRoles = make([]string, 100) },
	}
	for name, mutate := range bad {
		c := good
		mutate(&c)
		if _, err := c.Normalized(SAMLOptions{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := good.Normalized(SAMLOptions{}); err != nil {
		t.Errorf("a good client: %v", err)
	}
}

func TestSAMLNameIDIsRecordedOncePerUserAndUniquePerClient(t *testing.T) {
	pool, ada, _ := tenants(t)
	if err := CreateSAMLClient(ctx, pool, "acme", samlSP("wiki"), SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	other, err := CreateUser(ctx, pool, "acme", NewUser{Profile: Profile{Username: "grace"}})
	if err != nil {
		t.Fatal(err)
	}
	first, err := SAMLNameID(ctx, pool, "acme", "wiki", ada, "ada@acme.com")
	if err != nil || first != "ada@acme.com" {
		t.Fatalf("%q %v", first, err)
	}
	// The same user gets the first value, whatever the address is now.
	if again, err := SAMLNameID(ctx, pool, "acme", "wiki", ada, "ada.l@acme.com"); err != nil || again != "ada@acme.com" {
		t.Errorf("%q %v", again, err)
	}
	// Another user may not get an identifier that was given to somebody else.
	if _, err := SAMLNameID(ctx, pool, "acme", "wiki", other.ID, "ada@acme.com"); !errors.Is(err, ErrNameIDTaken) {
		t.Errorf("%v", err)
	}
	if got, err := SAMLNameID(ctx, pool, "acme", "wiki", other.ID, "grace@acme.com"); err != nil || got != "grace@acme.com" {
		t.Errorf("%q %v", got, err)
	}
	pool.Close()
	if _, err := SAMLNameID(ctx, pool, "acme", "wiki", ada, "x@y.z"); err == nil || errors.Is(err, ErrNameIDTaken) {
		t.Errorf("%v", err)
	}
}
