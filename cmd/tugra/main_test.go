package main

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/dbtest"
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

	for name, c := range map[string]struct{ databaseURL, listen, want string }{
		"database unreachable": {"postgres://u@127.0.0.1:1/x", "127.0.0.1:0", "database not reachable"},
		"address in use":       {dbtest.New(t), busy.Addr().String(), "address already in use"},
	} {
		t.Run(name, func(t *testing.T) {
			env := map[string]string{
				"TUGRA_DATABASE_URL":   c.databaseURL,
				"TUGRA_PUBLIC_URL":     "http://localhost:8080",
				"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
				"TUGRA_LISTEN_ADDR":    c.listen,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := run(ctx, func(k string) string { return env[k] }, discard)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}
