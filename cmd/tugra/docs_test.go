package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
)

// The YAML of the installation guide and of the README must stay valid, so that
// a reader who copies it gets a working file. The environment variables are the
// ones the guide exports.
func TestDocumentedConfigurationsAreValid(t *testing.T) {
	secret := strings.Repeat("a", 64)
	env := declarative.Env{Lookup: func(name string) (string, bool) {
		switch name {
		case "PROVISIONER_SECRET", "BACKEND_SECRET", "BACKEND_CLIENT_SECRET":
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
