package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/version"
)

var discard = slog.New(slog.DiscardHandler)

func TestRunStopsWithoutSettings(t *testing.T) {
	err := run(context.Background(), func(string) string { return "" }, discard)
	if err == nil || !strings.Contains(err.Error(), "TUGRA_DATABASE_URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestRunServesUntilCancelled(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()

	env := map[string]string{
		"TUGRA_DATABASE_URL":   dbtest.New(t),
		"TUGRA_PUBLIC_URL":     "http://localhost:8080",
		"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"TUGRA_LISTEN_ADDR":    address,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(ctx, func(k string) string { return env[k] }, discard) }()

	client := &http.Client{Timeout: time.Second}
	ready := false
	for deadline := time.Now().Add(10 * time.Second); !ready && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if res, err := client.Get("http://" + address + "/readyz"); err == nil {
			ready = res.StatusCode == http.StatusOK
			_ = res.Body.Close()
		}
	}
	if !ready {
		t.Error("/readyz never answered 200")
	}
	res, err := client.Get("http://" + address + "/system/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(string(body), `"kty":"RSA"`) || strings.Contains(string(body), `"d":`) {
		t.Errorf("system keys: %d %s", res.StatusCode, body)
	}
	res, err = client.Get("http://" + address + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil || !strings.Contains(string(body), "tugra_encryption_values_pending 0") {
		t.Errorf("metrics: %v, the pending re-encryption is missing", err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRunFails(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()

	// The timeout is a limit for a hang, not part of the check. Startup reaches
	// the listener only after the migrations, and how long they take depends on
	// the machine, so "address in use" waits for the real error. An unreachable
	// database is only reported when the context ends, so that case is short.
	for name, c := range map[string]struct {
		databaseURL, listen, want string
		timeout                   time.Duration
	}{
		"database unreachable": {"postgres://u@127.0.0.1:1/x", "127.0.0.1:0", "database not reachable", 2 * time.Second},
		"address in use":       {dbtest.New(t), busy.Addr().String(), "address already in use", 2 * time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{
				"TUGRA_DATABASE_URL":   c.databaseURL,
				"TUGRA_PUBLIC_URL":     "http://localhost:8080",
				"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
				"TUGRA_LISTEN_ADDR":    c.listen,
			}
			ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
			defer cancel()
			err := run(ctx, func(k string) string { return env[k] }, discard)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestRunChecksTheConfigurationFileFirst(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		path := filepath.Join(dir, "tugra.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(path string) error {
		env := map[string]string{
			"TUGRA_DATABASE_URL":   "postgres://u@127.0.0.1:1/x", // never reached by a wrong file
			"TUGRA_PUBLIC_URL":     "http://localhost:8080",
			"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
			"TUGRA_CONFIG":         path,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return runWith(ctx, env)
	}
	const secret = "SECRET-in-the-file-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for name, c := range map[string]struct{ body, want string }{
		"unsupported key":   {"version: 1\ntenants:\n  - id: acme\n    settings: {access_token_ttl: 10m}\n", `"access_token_ttl" is not supported`},
		"missing reference": {"version: 1\nsystem:\n  clients:\n    - id: a\n      secret: ${TUGRA_TEST_UNSET_VARIABLE}\n      grants: []\n", "TUGRA_TEST_UNSET_VARIABLE"},
		"secret too short":  {"version: 1\nsystem:\n  clients:\n    - id: a\n      secret: short\n      grants: []\n", "a client secret needs"},
	} {
		err := run(write(c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := run(filepath.Join(dir, "missing.yaml")); err == nil || !strings.Contains(err.Error(), "cannot read the configuration file") {
		t.Errorf("missing file: %v", err)
	}
	// A good file lets startup go on, to the database.
	if err := run(write("version: 1\nrevision: 3\n")); err == nil || !strings.Contains(err.Error(), "database not reachable") {
		t.Errorf("good file: %v", err)
	}
}

func runWith(ctx context.Context, env map[string]string) error {
	return run(ctx, func(k string) string { return env[k] }, discard)
}

func TestRunAppliesTheConfigurationFile(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	path := filepath.Join(t.TempDir(), "tugra.yaml")
	if err := os.WriteFile(path, []byte("version: 1\nrevision: 1\ntenants:\n  - id: filed\n    name: From the file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	url := dbtest.New(t)
	env := map[string]string{
		"TUGRA_DATABASE_URL": url, "TUGRA_PUBLIC_URL": "http://localhost:8080", "TUGRA_LISTEN_ADDR": address,
		"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)), "TUGRA_CONFIG": path,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runWith(ctx, env) }()

	pool, err := db.Open(context.Background(), url, discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		tenant, err := directory.GetTenant(context.Background(), pool, "filed")
		if err == nil {
			if tenant.Name != "From the file" {
				t.Errorf("%+v", tenant)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the file was not applied: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
}

func TestHandleArgs(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "1.2.3"

	var out strings.Builder
	if done, err := handleArgs([]string{"--version"}, &out); !done || err != nil || out.String() != "tugra 1.2.3\n" {
		t.Errorf("--version: done=%v err=%v out=%q", done, err, out.String())
	}
	out.Reset()
	if done, err := handleArgs([]string{"-version"}, &out); !done || err != nil || out.String() != "tugra 1.2.3\n" {
		t.Errorf("-version: done=%v err=%v out=%q", done, err, out.String())
	}
	out.Reset()
	if done, err := handleArgs(nil, &out); done || err != nil || out.Len() != 0 {
		t.Errorf("no arguments: done=%v err=%v out=%q", done, err, out.String())
	}
	if done, err := handleArgs([]string{"--bogus"}, &out); done || err == nil || !strings.Contains(err.Error(), "--bogus") {
		t.Errorf("unknown argument: done=%v err=%v", done, err)
	}
}

func TestRunLogsVersion(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "9.9.9"

	var buf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	// The settings are missing, so run stops, but only after it logged the version.
	_ = run(context.Background(), func(string) string { return "" }, logger)
	if !strings.Contains(buf.String(), `"version":"9.9.9"`) {
		t.Errorf("startup log has no version: %s", buf.String())
	}
}

func TestExecute(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) }) // execute replaces the default logger
	var out, errOut strings.Builder
	if code := execute([]string{"--version"}, func(string) string { return "" }, &out, &errOut); code != 0 || !strings.HasPrefix(out.String(), "tugra ") {
		t.Errorf("--version: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := execute([]string{"--bogus"}, func(string) string { return "" }, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--bogus") {
		t.Errorf("unknown argument: code=%d err=%q", code, errOut.String())
	}
	out.Reset()
	if code := execute(nil, func(string) string { return "" }, &out, &errOut); code != 1 || !strings.Contains(out.String(), "TUGRA_DATABASE_URL") {
		t.Errorf("missing settings: code=%d out=%q", code, out.String())
	}
}

func TestReencryptTaskRunsOnlyDuringARotation(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	store := func(fills ...byte) *keys.Store {
		var other [][]byte
		for _, k := range fills[1:] {
			other = append(other, bytes.Repeat([]byte{k}, 32))
		}
		box, err := encrypt.New(bytes.Repeat([]byte{fills[0]}, 32), other...)
		if err != nil {
			t.Fatal(err)
		}
		return keys.NewStore(pool, box)
	}
	if _, err := store(1).Signing(ctx, directory.SystemTenant); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, nil))
	old, err := encrypt.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	smtp := mail.Settings{Host: "smtp.example.com", Username: "mailer", Password: "a password", From: "no-reply@example.com"}
	if err := mail.NewStore(pool, old).Put(ctx, directory.SystemTenant, smtp, true); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New(bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	secrets := []secretStore{keys.NewStore(pool, box), mail.NewStore(pool, box)}
	pending := pendingSecrets(secrets...)
	if n, err := pending(ctx); err != nil || n != 2 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	if err := reencrypt(false, logger, secrets...)(ctx); err != nil || out.Len() != 0 {
		t.Fatalf("without old keys: %v %s", err, out.String())
	}
	if err := reencrypt(true, logger, secrets...)(ctx); err != nil || !strings.Contains(out.String(), `"count":2`) {
		t.Fatalf("with old keys: %v %s", err, out.String())
	}
	if _, err := store(2).Signing(ctx, directory.SystemTenant); err != nil {
		t.Fatalf("the key was not moved: %v", err)
	}
	newOnly, err := encrypt.New(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := mail.NewStore(pool, newOnly).Effective(ctx, directory.SystemTenant); err != nil || got.Password != "a password" {
		t.Fatalf("the SMTP password was not moved: %v", err)
	}
	if n, err := pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending = %d, %v", n, err)
	}
}

func TestRunServesThePanelUnlessTurnedOff(t *testing.T) {
	for name, c := range map[string]struct {
		setting string
		status  int
	}{"default": {"", http.StatusOK}, "on": {"true", http.StatusOK}, "off": {"false", http.StatusNotFound}} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := l.Addr().String()
			_ = l.Close()
			env := map[string]string{
				"TUGRA_DATABASE_URL":   dbtest.New(t),
				"TUGRA_PUBLIC_URL":     "http://localhost:8080",
				"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
				"TUGRA_LISTEN_ADDR":    address,
				"TUGRA_PANEL_ENABLED":  c.setting,
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- run(ctx, func(k string) string { return env[k] }, discard) }()

			client := &http.Client{Timeout: time.Second}
			var res *http.Response
			for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if res, err = client.Get("http://" + address + "/admin/"); err == nil {
					break
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != c.status {
				t.Errorf("/admin/: %d, want %d", res.StatusCode, c.status)
			}
			if c.status == http.StatusOK && !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
				t.Errorf("policy = %q", res.Header.Get("Content-Security-Policy"))
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
