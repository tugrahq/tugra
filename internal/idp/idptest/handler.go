package idptest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type code struct {
	provider, clientID, redirect, nonce, challenge string
	user                                           User
	// tenant is the directory in the path of the Microsoft endpoints.
	tenant string
	// authTime: the request had max_age, so the token says when the person
	// signed in.
	authTime bool
	used     bool
	// aud and azp replace the audience and the authorized party of the token
	// (native tokens).
	aud string
	azp *string
}

// Handler serves the three endpoints of both providers below /google and
// /apple, and /control for a test that runs outside this process.
func (f *Fake) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, p := range []string{"google", "apple"} {
		mux.HandleFunc("/"+p+"/auth", func(w http.ResponseWriter, r *http.Request) { f.auth(w, r, p) })
		mux.HandleFunc("/"+p+"/token", func(w http.ResponseWriter, r *http.Request) { f.token(w, r, p) })
		mux.HandleFunc("/"+p+"/keys", func(w http.ResponseWriter, r *http.Request) { f.keys(w, r) })
	}
	f.registerMicrosoftGitHub(mux)
	mux.HandleFunc("/control", f.control)
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// userFor is the person who signs in; the caller holds the lock. A user set
// for "provider/tenant" wins over the one set for the provider, where the tenant
// is the one of the redirect URI (/t/<tenant>/login/social/...). So tests that
// run in parallel, each in a tenant of its own, do not meet.
func (f *Fake) userFor(provider, redirect string) User {
	if u, err := url.Parse(redirect); err == nil {
		if rest, ok := strings.CutPrefix(u.Path, "/t/"); ok {
			tenant, _, _ := strings.Cut(rest, "/")
			if per, ok := f.users[provider+"/"+tenant]; ok {
				return per
			}
		}
	}
	return f.users[provider]
}

func (f *Fake) clientID(provider string) string {
	switch provider {
	case "google":
		return GoogleClientID
	case "microsoft":
		return MicrosoftClientID
	case "github":
		return GitHubClientID
	}
	return AppleClientID
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// auth is the authorization endpoint.
func (f *Fake) auth(w http.ResponseWriter, r *http.Request, provider string) {
	f.count("auth")
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	q := r.Form
	fail := func(msg string) { http.Error(w, "fake provider: "+msg, http.StatusBadRequest) }
	switch {
	case q.Get("client_id") != f.clientID(provider):
		fail("unknown client_id")
		return
	case q.Get("response_type") != "code" && provider != "github": // GitHub is not sent one
		fail("response_type must be code")
		return
	case f.registered(q.Get("redirect_uri")) == "":
		fail("redirect_uri is not registered (Fake.RegisterRedirect)")
		return
	case q.Get("state") == "" || (q.Get("nonce") == "" && provider != "github"):
		fail("state and nonce are required")
		return
	case provider == "github" && q.Get("code_challenge") == "":
		fail("PKCE is required")
		return
	case provider == "apple" && q.Get("response_mode") != "form_post":
		fail("Apple needs response_mode=form_post for these scopes")
		return
	case (provider == "google" || provider == "microsoft") && q.Get("response_mode") != "":
		fail("Google callback is a query")
		return
	}
	f.mu.Lock()
	manual := f.manual
	f.mu.Unlock()
	if manual && r.Method == http.MethodGet {
		f.page(w, r, q)
		return
	}
	if manual && q.Get("decision") != "approve" {
		f.respond(w, provider, q, nil, "access_denied")
		return
	}
	f.mu.Lock()
	u := f.userFor(provider, q.Get("redirect_uri"))
	c := &code{provider: provider, clientID: q.Get("client_id"), redirect: q.Get("redirect_uri"), nonce: q.Get("nonce"), user: u, tenant: r.PathValue("tenant"), authTime: q.Get("max_age") != ""}
	if q.Get("code_challenge") != "" {
		if q.Get("code_challenge_method") != "S256" {
			f.mu.Unlock()
			fail("only S256 is supported")
			return
		}
		c.challenge = q.Get("code_challenge")
	}
	value := randomToken()
	f.codes[value] = c
	first := !f.seen[provider+"/"+u.Subject]
	f.seen[provider+"/"+u.Subject] = true
	f.mu.Unlock()
	extra := url.Values{"code": {value}}
	if provider == "apple" && first {
		// Apple sends the name once, in an unsigned field.
		first, last, _ := strings.Cut(u.Name, " ")
		if u.Name == "" {
			first, last = "Apple", "Person"
		}
		b, _ := json.Marshal(map[string]any{"name": map[string]string{"firstName": first, "lastName": last}, "email": u.Email})
		extra.Set("user", string(b))
	}
	f.respond(w, provider, q, extra, "")
}

// respond sends the person back to redirect_uri: a 303 with a query for
// Google, and the page with an auto-submitted POST form for Apple.
func (f *Fake) respond(w http.ResponseWriter, provider string, q url.Values, extra url.Values, errCode string) {
	redirect, err := url.Parse(f.registered(q.Get("redirect_uri")))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	vals := url.Values{"state": {q.Get("state")}}
	for k, v := range extra {
		vals[k] = v
	}
	if errCode != "" {
		vals.Set("error", errCode)
	}
	if provider != "apple" {
		rq := redirect.Query()
		for k, v := range vals {
			rq[k] = v
		}
		redirect.RawQuery = rq.Encode()
		w.Header().Set("Location", redirect.String())
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html><body><form method="post" action="%s">`, html.EscapeString(redirect.String()))
	for k, v := range vals {
		fmt.Fprintf(&b, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(k), html.EscapeString(v[0]))
	}
	b.WriteString(`<noscript><button>Continue</button></noscript></form><script>document.forms[0].submit()</script></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

// page is the consent page for a browser.
func (f *Fake) page(w http.ResponseWriter, r *http.Request, q url.Values) {
	var b strings.Builder
	b.WriteString(`<!doctype html><html><body><h1>Fake identity provider</h1><form method="post" action="` + html.EscapeString(r.URL.Path) + `">`)
	for k, v := range q {
		fmt.Fprintf(&b, `<input type="hidden" name="%s" value="%s">`, html.EscapeString(k), html.EscapeString(v[0]))
	}
	b.WriteString(`<button name="decision" value="approve">Approve</button><button name="decision" value="deny">Deny</button></form></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func sleep(r *http.Request, d time.Duration) {
	select {
	case <-time.After(d):
	case <-r.Context().Done():
	}
}

// token is the token endpoint.
func (f *Fake) token(w http.ResponseWriter, r *http.Request, provider string) {
	f.count("token")
	switch {
	case f.has(SlowToken):
		sleep(r, 10*time.Second)
	case f.has(Token500):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case f.has(TokenRedirect):
		http.Redirect(w, r, "/moved", http.StatusFound)
		return
	case f.has(TokenNotJSON):
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html>not json</html>")
		return
	case f.has(TokenBodyHuge):
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("x", 2<<20)+`"}`)
		return
	case f.has(TokenInvalidGrant):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	case f.has(TokenInvalidClient):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if provider == "microsoft" && r.PathValue("tenant") == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	form := r.PostForm
	if form.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	if !f.clientAuthOK(provider, form) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	f.mu.Lock()
	c := f.codes[form.Get("code")]
	if c != nil && c.used {
		c = nil // a code is used once
	} else if c != nil {
		c.used = true
	}
	f.mu.Unlock()
	if c == nil || c.provider != provider || c.clientID != form.Get("client_id") || c.redirect != form.Get("redirect_uri") || c.tenant != r.PathValue("tenant") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	if c.challenge != "" {
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if form.Get("code_verifier") == "" || subtle.ConstantTimeCompare([]byte(want), []byte(c.challenge)) != 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
			return
		}
	}
	resp := map[string]any{"access_token": "fake-access-token-" + randomToken(), "token_type": "Bearer", "expires_in": 3600}
	if !f.has(NoIDToken) {
		resp["id_token"] = f.idToken(provider, c)
	}
	writeJSON(w, http.StatusOK, resp)
}

// clientAuthOK checks the client secret: the string of Google, the ES256 JWT
// of Apple (verified with the test key, with its claims).
func (f *Fake) clientAuthOK(provider string, form url.Values) bool {
	if form.Get("client_id") != f.clientID(provider) {
		return false
	}
	secret := form.Get("client_secret")
	switch provider {
	case "google":
		return subtle.ConstantTimeCompare([]byte(secret), []byte(GoogleClientSecret)) == 1
	case "microsoft":
		return subtle.ConstantTimeCompare([]byte(secret), []byte(MicrosoftClientSecret)) == 1
	}
	tok, err := jwt.ParseSigned(secret, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(tok.Headers) != 1 || tok.Headers[0].KeyID != AppleKeyID {
		return false
	}
	var c jwt.Claims
	if tok.Claims(&f.appleKey.PublicKey, &c) != nil {
		return false
	}
	now := time.Now()
	return c.Issuer == AppleTeamID && c.Subject == AppleClientID && c.Audience.Contains("https://appleid.apple.com") &&
		c.Expiry != nil && c.IssuedAt != nil && now.Before(c.Expiry.Time()) && !c.IssuedAt.Time().After(now.Add(time.Minute)) &&
		c.Expiry.Time().Sub(c.IssuedAt.Time()) <= 180*24*time.Hour // Apple's own limit is 6 months
}

// control lets a program outside this process (the end-to-end run) set users
// and defects, and (GET) read the credentials that the fake accepts. Body: {"clear":true,"defects":["expired"],"users":{"google":{...}},"rotate":true,"manual":true}.
func (f *Fake) control(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		// The credentials that the fake accepts, for a test that sets up a
		// tenant. They are test values; the Apple key is made at start.
		writeJSON(w, http.StatusOK, map[string]any{
			"google":    map[string]string{"client_id": GoogleClientID, "client_secret": GoogleClientSecret},
			"microsoft": map[string]string{"client_id": MicrosoftClientID, "client_secret": MicrosoftClientSecret},
			"github":    map[string]string{"client_id": GitHubClientID, "client_secret": GitHubClientSecret},
			"apple":     map[string]string{"client_id": AppleClientID, "team_id": AppleTeamID, "key_id": AppleKeyID, "private_key": string(f.ApplePrivateKeyPEM())},
		})
		return
	}
	var in struct {
		Clear     bool            `json:"clear"`
		Defects   []Defect        `json:"defects"`
		Users     map[string]User `json:"users"`
		Rotate    bool            `json:"rotate"`
		Redirects []string        `json:"redirects"`
		Manual    *bool           `json:"manual"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if in.Clear {
		f.Clear()
	}
	f.Set(in.Defects...)
	for p, u := range in.Users {
		f.SetUser(p, u)
	}
	if in.Rotate {
		f.Rotate(false)
	}
	for _, r := range in.Redirects {
		f.RegisterRedirect(r)
	}
	if in.Manual != nil {
		f.SetManualApproval(*in.Manual)
	}
	w.WriteHeader(http.StatusNoContent)
}
