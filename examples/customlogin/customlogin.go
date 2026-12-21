// SPDX-License-Identifier: Apache-2.0

// Package customlogin is an example of an application that signs users in
// itself for a Tugra client with a login_url. Tugra sends the browser here with
// a login_challenge. The application signs the user in its own way, tells Tugra
// who it was, and sends the browser back to the URL that Tugra answers with.
//
// The application calls Tugra as the confidential client that the other client
// names in login_client. A real application would check its own user database,
// a directory or another identity provider in Authenticate, and keep its own
// session.
package customlogin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Config says where Tugra is, who this application is and how it knows its
// users.
type Config struct {
	// Issuer is the URL of the tenant, such as https://id.example.com/t/acme.
	Issuer string
	// ClientID and ClientSecret are the credentials of the login_client.
	ClientID, ClientSecret string
	// Authenticate checks the credentials and returns the id of the user in
	// Tugra, which is the sub claim of the user's tokens.
	Authenticate func(ctx context.Context, login, password string) (subject string, ok bool)
	// HTTP is used to call Tugra. The default has a timeout.
	HTTP *http.Client
}

// challengeForm is the form of a login challenge. Nothing else goes into a URL
// of a call to Tugra.
var challengeForm = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

var page = template.Must(template.New("login").Parse(`<!doctype html>
<meta charset="utf-8"><title>Sign in</title>
<h1>Sign in to {{.Name}}</h1>
{{if .Message}}<p role="alert">{{.Message}}</p>{{end}}
<form method="post" action="login">
<input type="hidden" name="login_challenge" value="{{.Challenge}}">
<label>Login <input name="login" autocomplete="username"></label>
<label>Password <input name="password" type="password" autocomplete="current-password"></label>
<button name="action" value="accept">Sign in</button>
<button name="action" value="reject">Cancel</button>
</form>
`))

// Handler serves GET and POST /login, the login_url of the client.
func Handler(cfg Config) http.Handler {
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		cfg.show(w, r, r.URL.Query().Get("login_challenge"), "")
	})
	mux.HandleFunc("POST /login", cfg.submit)
	return mux
}

// info is what Tugra says about a challenge.
type info struct {
	Client struct {
		ID   string `json:"client_id"`
		Name string `json:"name"`
	} `json:"client"`
}

func (cfg Config) show(w http.ResponseWriter, r *http.Request, challenge, message string) {
	var asked info
	if err := cfg.call(r.Context(), challenge, "", nil, &asked); err != nil {
		fail(w, err)
		return
	}
	name := asked.Client.Name
	if name == "" {
		name = asked.Client.ID
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = page.Execute(w, map[string]string{"Name": name, "Challenge": challenge, "Message": message})
}

func (cfg Config) submit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	challenge := r.PostFormValue("login_challenge")
	path, body := "/reject", map[string]any{"error": "access_denied"}
	if r.PostFormValue("action") != "reject" {
		subject, ok := cfg.Authenticate(r.Context(), r.PostFormValue("login"), r.PostFormValue("password"))
		if !ok {
			cfg.show(w, r, challenge, "The login or password is not right.")
			return
		}
		// The time of the sign-in, not of this request, if the application has
		// a session of its own.
		path, body = "/accept", map[string]any{"subject": subject, "auth_time": time.Now().Unix()}
	}
	var answer struct {
		RedirectTo string `json:"redirect_to"`
	}
	if err := cfg.call(r.Context(), challenge, path, body, &answer); err != nil {
		fail(w, err)
		return
	}
	if !strings.HasPrefix(answer.RedirectTo, cfg.Issuer+"/") {
		fail(w, errors.New("tugra answered with an address that is not its own"))
		return
	}
	http.Redirect(w, r, answer.RedirectTo, http.StatusSeeOther)
}

var errGone = errors.New("the sign-in has expired")

// call reads a challenge, or posts body to the action of it.
func (cfg Config) call(ctx context.Context, challenge, action string, body, into any) error {
	if !challengeForm.MatchString(challenge) {
		return errGone
	}
	method, payload := http.MethodGet, io.Reader(nil)
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		method, payload = http.MethodPost, bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.Issuer+"/login-challenges/"+challenge+action, payload)
	if err != nil {
		return err
	}
	req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := cfg.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(into)
	case http.StatusNotFound:
		return errGone
	}
	return fmt.Errorf("tugra answered %d", res.StatusCode)
}

func fail(w http.ResponseWriter, err error) {
	if errors.Is(err, errGone) {
		http.Error(w, "This sign-in has expired. Go back to the application and start again.", http.StatusBadRequest)
		return
	}
	log.Print(err)
	http.Error(w, "Something went wrong. Try again in a moment.", http.StatusBadGateway)
}
