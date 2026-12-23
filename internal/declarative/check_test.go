package declarative_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
)

func TestErrorsNameTheLine(t *testing.T) {
	file := "version: 1\n" + // 1
		"tenants:\n" + // 2
		"  - id: acme\n" + // 3
		"    name: Acme\n" + // 4
		"    roles:\n" + // 5
		"      - id: admin\n" + // 6
		"        name: Admin\n" + // 7
		"      - id: admin\n" + // 8
		"        name: Again\n" + // 9
		"    settings:\n" + // 10
		"      password_min_length: 12\n" + // 11
		"  - id: acme\n" + // 12
		"    name: Twice\n" // 13
	_, err := declarative.Parse([]byte(file), declarative.Env{})
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{
		"line 8: tenants[0] (acme).roles[1] (admin): the id is used twice",
		`line 11: tenants[0] (acme).settings: "password_min_length" is not supported by this version`,
		"line 12: tenants[1] (acme): the id is used twice",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is not in:\n%v", want, err)
		}
	}
}

// An unsupported key is reported at its line in the file, also where the
// file is written in a way that the decoder lays out differently when it
// reads the document again: flow style, comments, blank lines, anchors.
func TestAnUnsupportedKeyIsReportedAtItsLineInTheFile(t *testing.T) {
	for name, tc := range map[string]struct{ file, want string }{
		"flow mapping":  {"version: 1\ntenants:\n  - {id: acme, name: Acme, settings: {password_min_length: 8}}\n", `line 3: tenants[0] (acme).settings: "password_min_length"`},
		"flow settings": {"version: 1\ntenants:\n  - id: acme\n    settings: {password_min_length: 8}\n", `line 4: tenants[0] (acme).settings: "password_min_length"`},
		"comments":      {"# a\n# b\n# c\nversion: 1\n# d\ntenants:\n  - id: acme\n    # e\n    # f\n    settings:\n      # g\n      access_token_ttl: 5m\n", `line 12: tenants[0] (acme).settings: "access_token_ttl"`},
		"blank lines":   {"version: 1\n\n\n\ntenants:\n\n  - id: acme\n\n\n    settings:\n      password_min_length: 8\n", `line 11: tenants[0] (acme).settings: "password_min_length"`},
		"one line":      {"{version: 1, tenants: [{id: acme, name: Acme, settings: {password_min_length: 8}}]}", `line 1: tenants[0] (acme).settings: "password_min_length"`},
		"system":        {"version: 1\nsystem: {settings: {password_min_length: 8}}\n", `line 2: system.settings: "password_min_length"`},
		"crlf":          {"version: 1\r\ntenants:\r\n  - id: acme\r\n    settings:\r\n      password_min_length: 8\r\n", `line 5: tenants[0] (acme).settings: "password_min_length"`},
		"cr and ls":     {"version: 1\rtenants:\u2028  - id: acme\u0085    settings: {password_min_length: 8}", `line 4: tenants[0] (acme).settings: "password_min_length"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := declarative.Parse([]byte(tc.file), declarative.Env{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q in: %v", tc.want, err)
			}
		})
	}
}

func TestAMissingKeyIsReportedAtItsObject(t *testing.T) {
	_, err := declarative.Parse([]byte("version: 1\nsystem:\n  clients:\n    - id: a\n      grants: [client_credentials]\n"), declarative.Env{})
	if err == nil || !strings.Contains(err.Error(), "line 4: system.clients[0] (a): a client needs a secret") {
		t.Fatalf("%v", err)
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	t.Setenv("CHECK_SECRET", secret("check"))
	t.Setenv("CHECK_UNUSED", "x")
	secretFile := write("secret", secret("file")+"\n")
	path := write("tugra.yaml", `version: 1
system:
  clients:
    - id: provisioner
      secret: ${CHECK_SECRET}
      grants: [client_credentials]
      management_api: true
      roles: [operator]
tenants:
  - id: acme
    name: Acme
    adopt: true
    permissions:
      - invoice:read
      - {name: invoice:write, adopt: true}
    roles:
      - {id: accountant, name: Accountant, permissions: [invoice:read], adopt: true}
    clients:
      - id: backend
        secret: ${file:`+secretFile+`}
        grants: [client_credentials]
        roles: [accountant, auditor]
      - id: web
        secret: ${CHECK_SECRET}
        grants: [authorization_code]
        redirect_uris: [https://app.example.com/cb]
        login_url: https://app.example.com/login
        login_client: broker
`)
	r, err := declarative.Check(path)
	if err != nil {
		t.Fatal(err)
	}
	if r.Tenants != 1 || r.Permissions != 2 || r.Roles != 1 || r.Clients != 2 || r.SystemClients != 1 {
		t.Errorf("%+v", r)
	}
	if got := strings.Join(r.Variables, ","); got != "CHECK_SECRET" {
		t.Errorf("variables: %s", got)
	}
	if len(r.Files) != 1 || r.Files[0] != secretFile {
		t.Errorf("files: %v", r.Files)
	}
	if got := strings.Join(r.Adopt, ","); got != "tenant acme,permission acme/invoice:write,role acme/accountant" {
		t.Errorf("adopt: %s", got)
	}
	if got := strings.Join(r.Outside, ";"); got != "client system/provisioner has the role operator;client acme/backend has the role auditor;client acme/web has the login client broker" {
		t.Errorf("outside: %s", got)
	}
	// Nothing in a report is a value.
	if out := strings.Join(append(append(r.Variables, r.Files...), append(r.Adopt, r.Outside...)...), "\n"); strings.Contains(out, "SECRET-") {
		t.Errorf("the report shows a secret: %s", out)
	}
}

// What Check refuses is what Load refuses, with the same message.
func TestCheckFailsLikeLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tugra.yaml")
	body := "version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${CHECK_UNSET_VARIABLE}\n      grants: [client_credentials]\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fromLoad := declarative.Load(path, declarative.Env{})
	_, fromCheck := declarative.Check(path)
	if fromLoad == nil || fromCheck == nil || fromLoad.Error() != fromCheck.Error() {
		t.Fatalf("%v != %v", fromLoad, fromCheck)
	}
	if !regexp.MustCompile(`line 5: .*CHECK_UNSET_VARIABLE`).MatchString(fromCheck.Error()) {
		t.Errorf("%v", fromCheck)
	}
	if _, err := declarative.Check(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("a missing file passed")
	}
}

func TestCheckListsIdentityProviders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tugra.yaml")
	body := "version: 1\ntenants:\n  - id: acme\n    identity_providers:\n      google: {client_id: a.b, client_secret: '${CHECK_G}'}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHECK_G", secret("check"))
	r, err := declarative.Check(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.IdentityProviders) != 1 || r.IdentityProviders[0] != "acme/google" || strings.Join(r.Variables, ",") != "CHECK_G" {
		t.Errorf("%+v", r)
	}
	// Without the variable the file is wrong, at the line of the block.
	t.Setenv("CHECK_G", "")
	if _, err := declarative.Check(path); err == nil || !strings.Contains(err.Error(), "line 5") || strings.Contains(err.Error(), "SECRET-") {
		t.Errorf("%v", err)
	}
}
