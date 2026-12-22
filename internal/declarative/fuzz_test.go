package declarative

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
)

// injected is what every reference resolves to in the fuzz tests. It must
// never appear in an error.
const injected = "FUZZ-INJECTED-9f3a1c77d2b04e55a8c6e1f0b7d93a42"

var lineNumber = regexp.MustCompile(`(?m)^line (\d+): `)

func fuzzEnv() Env {
	return Env{
		Lookup:   func(string) (string, bool) { return injected, true },
		ReadFile: func(string) ([]byte, error) { return []byte(injected + "\n"), nil },
	}
}

func FuzzParse(f *testing.F) {
	if data, err := os.ReadFile("../../examples/tugra.yaml"); err == nil {
		f.Add(data)
	}
	for _, seed := range []string{
		"",
		"version: 1\n",
		"version: 1\ntenants:\n  - id: acme\n    name: ${NAME}\n",
		"version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${S}\n      grants: [client_credentials]\n",
		"version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${file:/run/secrets/s}\n",
		"version: 1\nsystem:\n  clients:\n    - id: a\n      secrets: [${A}, ${B}]\n",
		"version: 1\ntenants:\n  - id: ${A}\n    name: $${A}\n",
		"version: 1\ntenants:\n  - id: acme\n    settings:\n      refresh_token_idle_ttl: ${A}\n",
		"version: 1\ntenants:\n  - id: x\n    permissions: [${A}]\n    roles:\n      - id: r\n        permissions: [${A}]\n",
		"version: 1\ntenants:\n  - id: a\n    clients:\n      - id: c\n        public: true\n        grants: [authorization_code]\n        redirect_uris: [${A}, http://127.0.0.1/cb]\n        scopes: [openid]\n        login_url: ${A}\n        login_client: ${A}\n",
		"version: 1\ntenants: &a\n  - *a\n",
		"version: 1\n---\nversion: 1\n",
		"${\n", "${}", "${file:}", "$${", "{{{{", "\x00", "version: !!binary AAAA\n",
		"version: 1\ntenants:\n  - id: a\n    name: \"${A\"\n",
		"version: 1\nunknown: ${A}\n",
		"version: 1\ntenants:\n  - id: a\n    name: A\n  - id: a\n    name: B\n    settings:\n      password_min_length: 8\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := Parse(data, fuzzEnv())
		if err != nil {
			if strings.Contains(err.Error(), injected) {
				t.Fatalf("an error contains an injected value: %v", err)
			}
			// A line that an error names is a line of the file.
			for _, m := range lineNumber.FindAllStringSubmatch(err.Error(), -1) {
				if n, _ := strconv.Atoi(m[1]); n < 1 || n > strings.Count(string(data), "\n")+1 {
					t.Fatalf("line %d is not in a file of %d lines: %v", n, strings.Count(string(data), "\n")+1, err)
				}
			}
			return
		}
		// What Parse accepts is valid.
		for _, tenant := range file.Tenants {
			if err := identity.TenantID(tenant.ID); err != nil {
				t.Fatalf("tenant %q: %v", tenant.ID, err)
			}
			for _, p := range tenant.Permissions {
				if err := directory.ValidatePermission(p.Name); err != nil {
					t.Fatalf("permission %q: %v", p.Name, err)
				}
			}
			for _, c := range tenant.Clients {
				checkClient(t, c)
			}
		}
		for _, c := range file.System.Clients {
			checkClient(t, c)
		}
	})
}

func checkClient(t *testing.T, c Client) {
	t.Helper()
	if len(c.Secrets) > 2 || (c.Public && len(c.Secrets) > 0) || (!c.Public && len(c.Secrets) == 0) {
		t.Fatalf("client %q has %d secrets", c.ID, len(c.Secrets))
	}
	for _, s := range c.Secrets {
		if err := directory.ValidateSecret(s.Reveal()); err != nil {
			t.Fatalf("client %q: %v", c.ID, err)
		}
	}
}

func FuzzExpandString(f *testing.F) {
	for _, seed := range []string{
		"", "plain", "${A}", "$${A}", "$$${A}", "${", "}", "${}", "${A", "${file:x}", "${file:}", "${a b}",
		"${1A}", "x${A}y${B}z", "$$$${", "${${A}}", "${A}}", "\x00${A}",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, err := expandString(s, fuzzEnv())
		if err != nil && strings.Contains(err.Error(), injected) {
			t.Fatalf("an error contains an injected value: %v", err)
		}
		if !strings.Contains(s, "${") && out != s {
			t.Fatalf("%q changed to %q although it has no reference", s, out)
		}
	})
}
