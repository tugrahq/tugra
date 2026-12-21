// SPDX-License-Identifier: Apache-2.0

// Command customlogin runs the example login application with one demo account.
// It is configured with environment variables: TUGRA_ISSUER, CLIENT_ID and
// CLIENT_SECRET (the login_client), DEMO_LOGIN, DEMO_PASSWORD, DEMO_SUBJECT
// (the id of the user in Tugra) and LISTEN_ADDR (default :9100).
package main

import (
	"context"
	"crypto/subtle"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/tugrahq/tugra/examples/customlogin"
)

func main() {
	env := func(name string) string {
		v := os.Getenv(name)
		if v == "" {
			log.Fatal("set " + name)
		}
		return v
	}
	login, password, subject := env("DEMO_LOGIN"), env("DEMO_PASSWORD"), env("DEMO_SUBJECT")
	handler := customlogin.Handler(customlogin.Config{
		Issuer: env("TUGRA_ISSUER"), ClientID: env("CLIENT_ID"), ClientSecret: env("CLIENT_SECRET"),
		Authenticate: func(_ context.Context, gotLogin, gotPassword string) (string, bool) {
			same := subtle.ConstantTimeCompare([]byte(gotLogin), []byte(login)) & subtle.ConstantTimeCompare([]byte(gotPassword), []byte(password))
			return subject, same == 1
		},
	})
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":9100"
	}
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
