package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/version"
)

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := execute([]string{"version"}, func(string) string { return "" }, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("%d %s", code, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 || lines[0] != "tugra "+version.String() ||
		!regexp.MustCompile(`^commit \S+$`).MatchString(lines[1]) || !regexp.MustCompile(`^go go\d+\.\d+`).MatchString(lines[2]) {
		t.Errorf("%q", lines)
	}
	if code := execute([]string{"version", "extra"}, nil, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage: tugra version") {
		t.Errorf("%d %s", code, stderr.String())
	}
	// --version keeps its one line.
	stdout.Reset()
	if code := execute([]string{"--version"}, nil, &stdout, &stderr); code != 0 || stdout.String() != "tugra "+version.String()+"\n" {
		t.Errorf("%d %q", code, stdout.String())
	}
}

func TestCommitIDFromTheBuild(t *testing.T) {
	old := version.Commit
	t.Cleanup(func() { version.Commit = old })
	version.Commit = "0123abc"
	if got := version.CommitID(); got != "0123abc" {
		t.Errorf("%q", got)
	}
	version.Commit = ""
	if got := version.CommitID(); got == "" {
		t.Error("no commit and no fallback")
	}
}

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		path := filepath.Join(dir, "tugra.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		// The command reads none of the settings of the server.
		code := execute(append([]string{"config"}, args...), func(string) string { panic("the environment of the server was read") }, &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	const secret = "SECRET-check-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	t.Setenv("TUGRA_TEST_CHECK_SECRET", secret)

	good := write("version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${TUGRA_TEST_CHECK_SECRET}\n      grants: [client_credentials]\n")
	code, stdout, stderr := check("check", good)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "the file is valid") ||
		!strings.Contains(stdout, "TUGRA_TEST_CHECK_SECRET") || strings.Contains(stdout, secret) {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}

	// The same file fails at the check and at startup with one message.
	for name, body := range map[string]string{
		"unsupported key":   "version: 1\ntenants:\n  - id: acme\n    settings: {access_token_ttl: 10m}\n",
		"missing reference": "version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${TUGRA_TEST_UNSET_VARIABLE}\n      grants: []\n",
		"two errors":        "version: 1\ntenants:\n  - id: acme\n    name: A\n  - id: acme\n    name: B\n  - id: Bad Id\n",
		"not yaml":          "version: [\n",
	} {
		path := write(body)
		code, stdout, stderr := check("check", path)
		if code != 1 || stdout != "" || !strings.Contains(stderr, "line ") && name != "not yaml" {
			t.Errorf("%s: %d %q %q", name, code, stdout, stderr)
		}
		env := map[string]string{
			"TUGRA_DATABASE_URL":   "postgres://u@127.0.0.1:1/x",
			"TUGRA_PUBLIC_URL":     "http://localhost:8080",
			"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"TUGRA_CONFIG":         path,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := runWith(ctx, env)
		cancel()
		if err == nil || strings.TrimSuffix(stderr, "\n") != err.Error() {
			t.Errorf("%s: the check says %q and startup says %v", name, stderr, err)
		}
	}

	for _, args := range [][]string{{}, {"check"}, {"check", ""}, {"verify", good}, {"check", good, "more"}} {
		if code, _, stderr := check(args...); code != 2 || !strings.Contains(stderr, configUsage) {
			t.Errorf("%v: %d %q", args, code, stderr)
		}
	}
	if code, _, stderr := check("check", filepath.Join(dir, "missing.yaml")); code != 1 || !strings.Contains(stderr, "cannot read the configuration file") {
		t.Errorf("missing: %d %q", code, stderr)
	}
}
