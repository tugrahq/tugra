package main

import (
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	err := run(context.Background(), func(string) string { return "" }, logger)
	if err == nil || !strings.Contains(err.Error(), "TUGRA_DATABASE_URL") {
		t.Fatalf("missing settings: err = %v", err)
	}

	env := map[string]string{
		"TUGRA_DATABASE_URL":   "postgres://localhost/tugra",
		"TUGRA_PUBLIC_URL":     "http://localhost:8080",
		"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"TUGRA_LISTEN_ADDR":    "127.0.0.1:0",
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := run(ctx, func(k string) string { return env[k] }, logger); err != nil {
		t.Fatalf("cancelled run: %v", err)
	}
}
