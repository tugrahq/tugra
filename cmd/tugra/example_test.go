package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/examples/backend"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
)

// The example backend signs users in against a running service, and verifies
// the tokens with its public keys, as the installation guide describes.
func TestExampleBackendSignsInAndVerifies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()

	const clientSecret = "example-backend-secret-0123456789abcdef"
	t.Setenv("BACKEND_CLIENT_SECRET", clientSecret)
	path := filepath.Join(t.TempDir(), "tugra.yaml")
	config := `version: 1
tenants:
  - id: acme
    name: Acme
    permissions: [invoice:read]
    roles:
      - id: accountant
        name: Accountant
        permissions: [invoice:read]
    clients:
      - id: backend
        name: Backend
        secret: ${BACKEND_CLIENT_SECRET}
        grants: [direct_sign_in]
`
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	url := dbtest.New(t)
	env := map[string]string{
		"TUGRA_DATABASE_URL": url, "TUGRA_PUBLIC_URL": "http://" + address, "TUGRA_LISTEN_ADDR": address,
		"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)), "TUGRA_CONFIG": path,
	}
	done := make(chan error, 1)
	go func() { done <- runWith(ctx, env) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the service did not stop")
		}
	}()

	pool, err := db.Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := directory.GetClient(ctx, pool, "acme", "backend"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the configuration was not applied")
		}
	}
	for login, role := range map[string]string{"ada@acme.com": "accountant", "bob@acme.com": ""} {
		user, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{
			Profile: directory.Profile{Email: login, Name: login}, Password: "correct horse battery",
		})
		if err != nil {
			t.Fatal(err)
		}
		if role != "" {
			if err := directory.AssignRole(ctx, pool, "acme", user.ID, role); err != nil {
				t.Fatal(err)
			}
		}
	}

	app := httptest.NewServer(backend.New(backend.Config{
		Issuer: "http://" + address + "/t/acme", ClientID: "backend", ClientSecret: clientSecret, Audience: "backend",
	}).Handler())
	defer app.Close()

	login := func(email, password string) (int, string) {
		body := strings.NewReader(`{"login":"` + email + `","password":"` + password + `"}`)
		resp, err := http.Post(app.URL+"/login", "application/json", body)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.AccessToken
	}
	invoices := func(token string) int {
		req, _ := http.NewRequest("GET", app.URL+"/invoices", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	status, ada := login("ada@acme.com", "correct horse battery")
	if status != 200 || ada == "" {
		t.Fatalf("sign in: %d", status)
	}
	if got := invoices(ada); got != 200 {
		t.Errorf("a valid token: %d", got)
	}
	if got := invoices(""); got != 401 {
		t.Errorf("no token: %d", got)
	}
	if got := invoices(ada[:len(ada)-4] + "AAAA"); got != 401 {
		t.Errorf("a damaged signature: %d", got)
	}
	if got := invoices("not.a.token"); got != 401 {
		t.Errorf("garbage: %d", got)
	}
	if status, _ := login("ada@acme.com", "wrong password"); status != 401 {
		t.Errorf("a wrong password: %d", status)
	}
	// Signed in, but without the permission.
	if status, bob := login("bob@acme.com", "correct horse battery"); status != 200 || invoices(bob) != 403 {
		t.Errorf("a user without the permission: %d", status)
	}
	// A backend that expects another audience refuses the token.
	other := httptest.NewServer(backend.New(backend.Config{Issuer: "http://" + address + "/t/acme", ClientID: "backend", ClientSecret: clientSecret, Audience: "billing"}).Handler())
	defer other.Close()
	req, _ := http.NewRequest("GET", other.URL+"/invoices", nil)
	req.Header.Set("Authorization", "Bearer "+ada)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 401 {
		t.Errorf("another audience: %v", err)
	}
}
