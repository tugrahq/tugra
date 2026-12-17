// SPDX-License-Identifier: Apache-2.0

// Command backend runs the example backend. It is configured with environment
// variables: TUGRA_ISSUER, CLIENT_ID, CLIENT_SECRET, AUDIENCE (default: the
// client id) and LISTEN_ADDR (default :9000).
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/tugrahq/tugra/examples/backend"
)

func main() {
	get := func(name, fallback string) string {
		if v := os.Getenv(name); v != "" {
			return v
		}
		return fallback
	}
	id := get("CLIENT_ID", "")
	cfg := backend.Config{Issuer: get("TUGRA_ISSUER", ""), ClientID: id, ClientSecret: get("CLIENT_SECRET", ""), Audience: get("AUDIENCE", id)}
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" {
		log.Fatal("set TUGRA_ISSUER, CLIENT_ID and CLIENT_SECRET")
	}
	srv := &http.Server{Addr: get("LISTEN_ADDR", ":9000"), Handler: backend.New(cfg).Handler(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
