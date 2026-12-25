package idptest

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
)

// Defects of the GitHub API.
const (
	// API500 makes GET /user and GET /user/emails answer 500.
	API500 Defect = "api_500"
	// EmailsForbidden makes GET /user/emails answer 403, as for a token that was
	// not granted user:email.
	EmailsForbidden Defect = "emails_forbidden"
	// BadUserID makes GET /user answer an id that is not a number.
	BadUserID Defect = "bad_user_id"
	// NoAccessToken makes the token endpoint answer 200 without an access token.
	NoAccessToken Defect = "no_access_token"
)

// registerMicrosoftGitHub adds the endpoints of Microsoft (below
// /microsoft/<directory>) and of GitHub (below /github) to the mux.
func (f *Fake) registerMicrosoftGitHub(mux *http.ServeMux) {
	mux.HandleFunc("/microsoft/{tenant}/auth", func(w http.ResponseWriter, r *http.Request) { f.auth(w, r, "microsoft") })
	mux.HandleFunc("/microsoft/{tenant}/token", func(w http.ResponseWriter, r *http.Request) { f.token(w, r, "microsoft") })
	mux.HandleFunc("/microsoft/keys", func(w http.ResponseWriter, r *http.Request) { f.keys(w, r) })
	mux.HandleFunc("/github/auth", func(w http.ResponseWriter, r *http.Request) { f.auth(w, r, "github") })
	mux.HandleFunc("/github/token", f.githubToken)
	mux.HandleFunc("/github/api/user", f.githubUser)
	mux.HandleFunc("/github/api/user/emails", f.githubEmails)
}

// githubToken is the token endpoint of GitHub: the answer is JSON, and a
// refusal is a 200 with an error field, as GitHub does it.
func (f *Fake) githubToken(w http.ResponseWriter, r *http.Request) {
	f.count("token")
	refuse := func(code string) { writeJSON(w, http.StatusOK, map[string]string{"error": code}) }
	switch {
	case f.has(Token500):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case f.has(TokenInvalidGrant):
		refuse("bad_verification_code")
		return
	case f.has(TokenInvalidClient):
		refuse("incorrect_client_credentials")
		return
	case f.has(TokenNotJSON):
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>not json</html>"))
		return
	}
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		refuse("invalid_request")
		return
	}
	form := r.PostForm
	if form.Get("client_id") != GitHubClientID || subtle.ConstantTimeCompare([]byte(form.Get("client_secret")), []byte(GitHubClientSecret)) != 1 {
		refuse("incorrect_client_credentials")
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
	if c == nil || c.provider != "github" || c.redirect != form.Get("redirect_uri") {
		refuse("bad_verification_code")
		return
	}
	if c.challenge != "" {
		sum := sha256.Sum256([]byte(form.Get("code_verifier")))
		want := base64.RawURLEncoding.EncodeToString(sum[:])
		if form.Get("code_verifier") == "" || subtle.ConstantTimeCompare([]byte(want), []byte(c.challenge)) != 1 {
			refuse("bad_verification_code")
			return
		}
	}
	if f.has(NoAccessToken) {
		writeJSON(w, http.StatusOK, map[string]string{"token_type": "bearer"})
		return
	}
	access := "gho_fake" + randomToken()
	f.mu.Lock()
	f.tokens[access] = c.user
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"access_token": access, "token_type": "bearer", "scope": "read:user,user:email"})
}

// githubAccount finds the person of the access token of a request of the API.
func (f *Fake) githubAccount(w http.ResponseWriter, r *http.Request, endpoint string) (User, bool) {
	f.count(endpoint)
	if f.has(API500) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"message": "server error"})
		return User{}, false
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	u, found := f.tokens[token]
	f.mu.Unlock()
	if !ok || !found || r.Header.Get("User-Agent") == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"message": "Bad credentials"})
		return User{}, false
	}
	return u, true
}

func (f *Fake) githubUser(w http.ResponseWriter, r *http.Request) {
	u, ok := f.githubAccount(w, r, "api_user")
	if !ok {
		return
	}
	var id any = json.Number(u.Subject)
	if f.has(BadUserID) {
		id = "not-a-number"
	}
	body := map[string]any{"id": id, "login": u.Login}
	if u.Name != "" {
		body["name"] = u.Name
	}
	writeJSON(w, http.StatusOK, body)
}

func (f *Fake) githubEmails(w http.ResponseWriter, r *http.Request) {
	u, ok := f.githubAccount(w, r, "api_emails")
	if !ok {
		return
	}
	if f.has(EmailsForbidden) {
		writeJSON(w, http.StatusForbidden, map[string]string{"message": "You need the user:email scope"})
		return
	}
	list := u.GitHubEmails
	if list == nil && u.Email != "" {
		list = []GitHubEmail{{Email: u.Email, Primary: true, Verified: u.EmailVerified}}
	}
	if list == nil {
		list = []GitHubEmail{}
	}
	writeJSON(w, http.StatusOK, list)
}
