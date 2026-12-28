package main

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/passkey/passkeytest"
)

const (
	walkPublicURL = "http://localhost:8080"
	walkPassword  = "correct horse battery"
)

var walkHidden = regexp.MustCompile(`<input type="hidden" name="(\w+)" value="([^"]*)">`)

// walker is a browser of the running server: it keeps cookies and follows no
// redirect by itself.
type walker struct {
	address string
	cookies map[string]string
}

type walked struct {
	status   int
	location string
	body     string
}

func (w *walker) do(t *testing.T, method, path, contentType, body string, basic ...string) walked {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+w.address+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Origin", walkPublicURL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range w.cookies {
		req.Header.Add("Cookie", name+"="+value)
	}
	if len(basic) == 2 {
		req.SetBasicAuth(basic[0], url.QueryEscape(basic[1]))
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(w.cookies, c.Name)
		} else {
			w.cookies[c.Name] = c.Value
		}
	}
	location := res.Header.Get("Location")
	if u, err := url.Parse(location); err == nil && location != "" {
		location = u.RequestURI()
	}
	return walked{status: res.StatusCode, location: location, body: string(raw)}
}

func (w *walker) json(t *testing.T, path string, body map[string]string, basic ...string) (walked, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	res := w.do(t, http.MethodPost, path, "application/json", string(raw), basic...)
	out := map[string]any{}
	_ = json.Unmarshal([]byte(res.body), &out)
	return res, out
}

func (w *walker) form(t *testing.T, path, page string, values map[string]string) walked {
	t.Helper()
	form := url.Values{}
	for _, m := range walkHidden.FindAllStringSubmatch(page, -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	form.Del("passkey_start")
	for k, v := range values {
		form.Set(k, v)
	}
	return w.do(t, http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
}

// browserSignIn starts an authorization request of the application and sends the
// password on the sign-in page. It returns the answer of the last page.
func (w *walker) browserSignIn(t *testing.T, login string) walked {
	t.Helper()
	query := url.Values{
		"response_type": {"code"}, "scope": {"openid"}, "client_id": {"spa"}, "redirect_uri": {"http://127.0.0.1/cb"}, "state": {"s"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}, "prompt": {"login"},
	}
	start := w.do(t, http.MethodGet, "/t/acme/authorize?"+query.Encode(), "", "")
	page := w.do(t, http.MethodGet, start.location, "", "")
	if page.status != http.StatusOK {
		t.Fatalf("sign-in page: %d %d %s\n%s", start.status, page.status, start.location, page.body)
	}
	res := w.form(t, "/t/acme/login", page.body, map[string]string{"login": login, "password": walkPassword})
	if res.status == http.StatusSeeOther && strings.HasPrefix(res.location, "/t/acme/login/mfa") {
		return w.do(t, http.MethodGet, res.location, "", "")
	}
	return res
}

// TestEveryPasswordEntryPointAsksForTheSecondStep walks every way into an
// account with a password, for a user whose only factor is a passkey and for a
// user without a factor in a tenant that requires one.
func TestEveryPasswordEntryPointAsksForTheSecondStep(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	env := map[string]string{
		"TUGRA_DATABASE_URL":   dbtest.New(t),
		"TUGRA_PUBLIC_URL":     walkPublicURL,
		"TUGRA_ENCRYPTION_KEY": testKey(),
		"TUGRA_LISTEN_ADDR":    address,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, func(k string) string { return env[k] }, discard) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	up := false
	for deadline := time.Now().Add(10 * time.Second); !up && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if res, err := http.Get("http://" + address + "/readyz"); err == nil {
			up = res.StatusCode == http.StatusOK
			_ = res.Body.Close()
		}
	}
	if !up {
		t.Fatal("/readyz never answered 200")
	}

	bg := context.Background()
	pool, err := db.Open(bg, env["TUGRA_DATABASE_URL"], discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(directory.CreateTenant(bg, pool, "acme", "Acme"))
	secret := directory.NewSecret()
	must(directory.CreateClient(bg, pool, "acme", directory.Client{ID: "backend", Audience: "api", Grants: []string{directory.GrantDirectSignIn}}))
	_, err = directory.AddClientSecret(bg, pool, "acme", "backend", secret)
	must(err)
	must(directory.CreateClient(bg, pool, "acme", directory.Client{ID: "spa", Public: true, Scopes: []string{"openid"}, Grants: []string{directory.GrantAuthorizationCode}, RedirectURIs: []string{"http://127.0.0.1/cb"}}))
	must(directory.CreateRole(bg, pool, "acme", directory.Role{ID: "viewer", Permissions: []string{"tugra:users:read"}}))
	users := map[string]directory.User{}
	for _, login := range []string{"keyed", "bare"} {
		u, err := directory.CreateUser(bg, pool, "acme", directory.NewUser{Profile: directory.Profile{Email: login + "@acme.example"}, Password: walkPassword})
		must(err)
		must(directory.AssignRole(bg, pool, "acme", u.ID, "viewer"))
		users[login] = u
	}

	// Both users have a browser on their account page from before, when the
	// password was all there was.
	accounts := map[string]*walker{}
	for login := range users {
		w := &walker{address: address, cookies: map[string]string{}}
		if res := w.browserSignIn(t, login+"@acme.example"); res.status != http.StatusSeeOther || !strings.HasPrefix(res.location, "/cb") {
			t.Fatalf("%s: sign-in before the factors: %d %s\n%s", login, res.status, res.location, res.body)
		}
		accounts[login] = w
	}

	store, err := passkey.NewStore(pool, walkPublicURL)
	must(err)
	options, ceremony, err := store.Begin(bg, "acme", users["keyed"].ID, "keyed", "Keyed")
	must(err)
	_, err = store.Finish(bg, "acme", users["keyed"].ID, ceremony, "Key", passkeytest.New(walkPublicURL).Create(options))
	must(err)
	_, err = pool.Exec(bg, `UPDATE tenants SET mfa_policy = 'required' WHERE id = 'acme'`)
	must(err)

	for login, want := range map[string]string{"keyed": "mfa_required", "bare": "mfa_enrollment_required"} {
		t.Run(login, func(t *testing.T) {
			email := login + "@acme.example"
			anonymous := func() *walker { return &walker{address: address, cookies: map[string]string{}} }
			sessions := func() (n int) {
				t.Helper()
				must(pool.QueryRow(bg, `SELECT (SELECT count(*) FROM sessions WHERE user_id = $1) + (SELECT count(*) FROM panel_sessions WHERE user_id = $1) + (SELECT count(*) FROM sso_sessions WHERE user_id = $1)`, users[login].ID).Scan(&n))
				return n
			}
			before := sessions()

			// The direct sign-in.
			res, body := anonymous().json(t, "/t/acme/sign-in", map[string]string{"login": email, "password": walkPassword}, "backend", secret)
			if body["status"] != want || body["access_token"] != nil {
				t.Errorf("direct sign-in: %d %s", res.status, res.body)
			}

			// The password change of the direct API, with and without a code.
			for _, code := range []string{"", "123456"} {
				res, body = anonymous().json(t, "/t/acme/change-password", map[string]string{"login": email, "password": walkPassword, "new_password": "another long password", "code": code}, "backend", secret)
				if res.status != http.StatusUnauthorized || body["error"] != want {
					t.Errorf("change-password: %d %s", res.status, res.body)
				}
			}

			// The admin panel.
			res, body = anonymous().json(t, "/api/v1/panel/sign-in", map[string]string{"realm": "acme", "login": email, "password": walkPassword})
			if body["status"] != want || body["csrf_token"] != nil {
				t.Errorf("panel: %d %s", res.status, res.body)
			}
			if passkeys := body["passkey"] == true; passkeys != (login == "keyed") || body["code"] != nil {
				t.Errorf("panel offers: %s", res.body)
			}

			// The sign-in page of a browser.
			w := anonymous()
			page := w.browserSignIn(t, email)
			offersPasskey := strings.Contains(page.body, "Use a passkey")
			asksSetUp := strings.Contains(page.body, `class="secret"`) || strings.Contains(page.body, "Enrolment code") || strings.Contains(page.body, "enrolment code")
			if page.status != http.StatusOK || offersPasskey != (login == "keyed") || (login == "bare" && !asksSetUp) || (login == "keyed" && strings.Contains(page.body, `name="code"`)) {
				t.Errorf("sign-in page: %d %s\n%s", page.status, page.location, page.body)
			}

			// The password change of the account page, in the browser from before.
			account := accounts[login]
			home := account.do(t, http.MethodGet, "/t/acme/account", "", "")
			if home.status != http.StatusOK {
				t.Fatalf("account page: %d\n%s", home.status, home.body)
			}
			changed := account.form(t, "/t/acme/account", home.body, map[string]string{"action": "password", "password": walkPassword, "new_password": "another long password"})
			if changed.status != http.StatusUnauthorized || strings.Contains(changed.body, "Your password is changed") {
				t.Errorf("account page: %d\n%s", changed.status, changed.body)
			}

			// Only the browser from before has a session: the walk opened none.
			if after := sessions(); after != before {
				t.Errorf("%d sessions, %d before", after, before)
			}
			if _, err := directory.AuthenticateUser(bg, pool, "acme", email, walkPassword, nil); err != nil {
				t.Errorf("the password was changed: %v", err)
			}
		})
	}
}
