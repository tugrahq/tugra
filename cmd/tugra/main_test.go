package main

import (
	"context"
	"encoding/base64"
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
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
