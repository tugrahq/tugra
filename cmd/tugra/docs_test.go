package main

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
)

// The YAML of the installation guide, of the README and of the single sign-on
// guides must stay valid, so that a reader who copies it gets a working file.
// The environment variables are the ones the guides export.
func TestDocumentedConfigurationsAreValid(t *testing.T) {
	secret := strings.Repeat("a", 64)
	env := declarative.Env{Lookup: func(name string) (string, bool) {
		switch name {
		case "PROVISIONER_SECRET", "BACKEND_SECRET", "BACKEND_CLIENT_SECRET", "GRAFANA_CLIENT_SECRET", "ARGOCD_CLIENT_SECRET":
			return secret, true
		}
		return "", false
	}}
	tests := []struct {
		name, file string
		block      *regexp.Regexp
		tenants    int
	}{
		{"installation guide", "../../docs/installation.md", regexp.MustCompile("(?s)cat > tugra\\.yaml <<'YAML'\n(.*?)\nYAML\n"), 1},
		{"README", "../../README.md", regexp.MustCompile("(?s)```yaml\n(.*?)\n```"), 1},
		{"Grafana example", "../../examples/grafana/tugra.yaml", regexp.MustCompile("(?s)(.*)"), 1},
		{"Argo CD example", "../../examples/argocd/tugra.yaml", regexp.MustCompile("(?s)(.*)"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := os.ReadFile(tt.file)
			if err != nil {
				t.Fatal(err)
			}
			m := tt.block.FindSubmatch(raw)
			if m == nil {
				t.Fatal("no YAML block found")
			}
			f, err := declarative.Parse(m[1], env)
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Tenants) != tt.tenants {
				t.Errorf("%d tenants, want %d", len(f.Tenants), tt.tenants)
			}
		})
	}
}

// The Gitea and oauth2-proxy guides give the configuration that the nightly
// client tests run (scripts/clients). The guides must not drift from it: the
// client of Tugra, the settings of the client and the flags of the Gitea
// command are compared with the files of the tests, after the addresses of the
// test are replaced by the ones of the guide.
func TestClientGuidesMatchTheTestedFiles(t *testing.T) {
	read := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	blocks := func(guide, lang string) []string {
		var out []string
		for _, m := range regexp.MustCompile("(?s)```"+lang+"\n(.*?)\n```").FindAllStringSubmatch(guide, -1) {
			out = append(out, m[1])
		}
		return out
	}
	// The lines of the client entry in a Tugra configuration, without comments and secrets.
	clientLines := func(text, id string) []string {
		var out []string
		in := false
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "- id: ") {
				in = trimmed == "- id: "+id || strings.HasPrefix(trimmed, "- id: "+id+" ")
			}
			if !in {
				continue
			}
			trimmed = strings.TrimSpace(regexp.MustCompile(`\s+#.*$`).ReplaceAllString(trimmed, ""))
			if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				out = append(out, trimmed)
			}
		}
		sort.Strings(out)
		return out
	}
	// KEY=value lines of a shell block, or KEY: value lines of a compose file.
	settings := func(text, prefix, sep string) map[string]string {
		out := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			key, value, ok := strings.Cut(line, sep)
			if !ok {
				continue
			}
			value = strings.TrimSpace(regexp.MustCompile(`\s+#.*$`).ReplaceAllString(value, ""))
			out[key] = strings.Trim(value, `"`)
		}
		return out
	}
	without := func(m map[string]string, keys ...string) map[string]string {
		for _, k := range keys {
			delete(m, k)
		}
		return m
	}

	t.Run("Gitea", func(t *testing.T) {
		guide := read("../../docs/guides/gitea.md")
		repl := strings.NewReplacer("http://localhost:13000", "https://git.example.com", "http://tugra.test:18081", "https://id.example.com")
		// The client entry.
		var fromGuide []string
		for _, b := range blocks(guide, "yaml") {
			fromGuide = clientLines(b, "gitea")
		}
		fromTest := clientLines(repl.Replace(read("../../scripts/clients/gitea/tugra.yaml")), "gitea")
		if !reflect.DeepEqual(fromGuide, fromTest) {
			t.Errorf("client of the guide\n%q\ndiffers from scripts/clients/gitea/tugra.yaml\n%q", fromGuide, fromTest)
		}
		// The settings of Gitea.
		var env map[string]string
		for _, b := range blocks(guide, "bash") {
			if strings.Contains(b, "GITEA__") {
				env = settings(b, "GITEA__", "=")
			}
		}
		compose := settings(repl.Replace(read("../../scripts/clients/gitea/compose.yaml")), "GITEA__", ": ")
		without(compose, "GITEA__security__INSTALL_LOCK", "GITEA__server__DOMAIN", "GITEA__server__HTTP_PORT", "GITEA__database__DB_TYPE")
		if !reflect.DeepEqual(env, compose) {
			t.Errorf("settings of the guide\n%v\ndiffer from compose.yaml\n%v", env, compose)
		}
		// The flags of the command: the guide's last block with add-oauth, and run.py.
		flags := func(text string) map[string][]string {
			out := map[string][]string{}
			for _, m := range regexp.MustCompile(`"?(--[a-z-]+)"?[ ,]+"?([^"\s,)\\]+)"?`).FindAllStringSubmatch(text, -1) {
				if m[1] == "--secret" || m[1] == "--auto-discover-url" {
					continue
				}
				out[m[1]] = append(out[m[1]], m[2])
			}
			return out
		}
		var command string
		for _, b := range blocks(guide, "bash") {
			if strings.Contains(b, "gitea admin auth add-oauth") {
				command = b
			}
		}
		py := read("../../scripts/clients/gitea/run.py")
		start := strings.Index(py, "def add_source")
		end := strings.Index(py, "def main")
		if start < 0 || end < start {
			t.Fatal("add_source not found in run.py")
		}
		if got, want := flags(command), flags(py[start:end]); len(want) == 0 || !reflect.DeepEqual(got, want) {
			t.Errorf("flags of the guide\n%v\ndiffer from run.py\n%v", got, want)
		}
		if !strings.Contains(command, "https://id.example.com/t/acme/.well-known/openid-configuration") {
			t.Error("the command of the guide has no discovery URL")
		}
	})

	t.Run("Argo CD", func(t *testing.T) {
		guide := read("../../docs/guides/argocd.md")
		repl := strings.NewReplacer("https://localhost:8081", "https://argocd.example.com", "TUGRA_URL", "https://id.example.com", "ARGOCD_URL", "https://argocd.example.com")
		all := blocks(guide, "yaml")
		find := func(contains string) string {
			for _, b := range all {
				if strings.Contains(b, contains) {
					return b
				}
			}
			t.Fatalf("no YAML block with %q in the guide", contains)
			return ""
		}
		lines := func(text string, skip ...string) []string {
			var out []string
			for _, line := range strings.Split(text, "\n") {
				line = strings.TrimSpace(regexp.MustCompile(`\s+#.*$`).ReplaceAllString(line, ""))
				if line == "" || strings.HasPrefix(line, "#") || line == "data:" || slices.Contains(skip, line) {
					continue
				}
				out = append(out, line)
			}
			sort.Strings(out)
			return out
		}
		for _, id := range []string{"argocd", "argocd-cli"} {
			got := clientLines(find("- id: argocd-cli"), id)
			want := clientLines(repl.Replace(read("../../examples/argocd/tugra.yaml")), id)
			if len(want) == 0 || !reflect.DeepEqual(got, want) {
				t.Errorf("client %s of the guide\n%q\ndiffers from examples/argocd/tugra.yaml\n%q", id, got, want)
			}
		}
		// The certificate is only for an authority of your own, the guide says so in words.
		cmGuide := lines(find("oidc.config"))
		cmExample := lines(repl.Replace(read("../../examples/argocd/argocd-cm.yaml")), "rootCA: |", "TUGRA_CA")
		if !reflect.DeepEqual(cmGuide, cmExample) {
			t.Errorf("argocd-cm of the guide\n%q\ndiffers from examples/argocd/argocd-cm.yaml\n%q", cmGuide, cmExample)
		}
		rbacGuide, rbacExample := lines(find("policy.csv")), lines(read("../../examples/argocd/argocd-rbac-cm.yaml"))
		if !reflect.DeepEqual(rbacGuide, rbacExample) {
			t.Errorf("argocd-rbac-cm of the guide\n%q\ndiffers from examples/argocd/argocd-rbac-cm.yaml\n%q", rbacGuide, rbacExample)
		}
	})

	t.Run("oauth2-proxy", func(t *testing.T) {
		guide := read("../../docs/guides/oauth2-proxy.md")
		repl := strings.NewReplacer("http://localhost:14180", "https://app.example.com", "http://tugra.test:18082", "https://id.example.com", "tugra.test:18082", "id.example.com")
		var fromGuide []string
		for _, b := range blocks(guide, "yaml") {
			fromGuide = clientLines(b, "proxy")
		}
		fromTest := clientLines(repl.Replace(read("../../scripts/clients/oauth2-proxy/tugra.yaml")), "proxy")
		if !reflect.DeepEqual(fromGuide, fromTest) {
			t.Errorf("client of the guide\n%q\ndiffers from scripts/clients/oauth2-proxy/tugra.yaml\n%q", fromGuide, fromTest)
		}
		var env map[string]string
		for _, b := range blocks(guide, "bash") {
			if strings.Contains(b, "OAUTH2_PROXY_PROVIDER=") {
				env = settings(b, "OAUTH2_PROXY_", "=")
			}
		}
		compose := settings(repl.Replace(read("../../scripts/clients/oauth2-proxy/compose.yaml")), "OAUTH2_PROXY_", ": ")
		// What differs on purpose: secrets, plain HTTP of the test, the test's upstream and route, the listen address is shared.
		secrets := []string{"OAUTH2_PROXY_CLIENT_SECRET", "OAUTH2_PROXY_COOKIE_SECRET"}
		without(compose, append(secrets, "OAUTH2_PROXY_COOKIE_SECURE", "OAUTH2_PROXY_UPSTREAMS", "OAUTH2_PROXY_SKIP_AUTH_ROUTES")...)
		without(env, secrets...)
		if !reflect.DeepEqual(env, compose) {
			t.Errorf("settings of the guide\n%v\ndiffer from compose.yaml\n%v", env, compose)
		}
		if env["OAUTH2_PROXY_BACKEND_LOGOUT_URL"] == "" || !strings.Contains(env["OAUTH2_PROXY_BACKEND_LOGOUT_URL"], "id_token_hint={id_token}") {
			t.Error("the guide has no backend logout URL with the ID token")
		}
	})
}
