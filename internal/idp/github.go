package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/identity"
)

// GitHub is OAuth 2.0 only: there is no ID token. The flow is the authorization
// code with PKCE; the person is then read with the access token, which is used
// for two requests and dropped:
//
//	GET /user         the numeric id, the only stable name of the account (the
//	                  login name can change and is given to somebody else), and
//	                  the display name
//	GET /user/emails  the primary address and whether GitHub verified it
//
// Only a verified primary address counts. The endpoints are constants, like
// those of Google and Apple; GitHub Enterprise Server is not a fixed host and
// is reached as a generic provider where it speaks OpenID Connect.

// githubScopes: the profile and the addresses, read only.
const githubScopes = "read:user user:email"

// Limits of the answers of the API.
const (
	maxGitHubBody = 1 << 20 // bytes
	// maxGitHubID keeps the id exact as a JSON number (2^53).
	maxGitHubID = 1 << 53
	// emailsPerPage is the page size of GET /user/emails, the largest GitHub
	// allows. A person with more addresses than that is not looked at further.
	emailsPerPage = 100
)

type github struct {
	ep    Endpoints
	fetch *fetcher
}

// NewGitHub returns the GitHub provider with the given endpoints (use the
// constants of Default in production). client nil means NewClient().
func NewGitHub(ep Endpoints, client *http.Client, opts ...Option) Provider {
	o := collect(opts)
	return &github{ep: ep, fetch: newFetcher(client, "github", ep.hosts(), o.observer)}
}

func (g *github) Name() string         { return "github" }
func (g *github) ResponseMode() string { return "query" }
func (g *github) ProvesAuthTime() bool { return false }

func (g *github) AuthURL(a AuthParams) string {
	q := url.Values{
		"client_id":    {a.ClientID},
		"redirect_uri": {a.RedirectURI},
		"scope":        {githubScopes},
		"state":        {a.State},
	}
	if a.CodeChallenge != "" {
		q.Set("code_challenge", a.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if a.Reauth {
		q.Set("prompt", "select_account")
	}
	sep := "?"
	if strings.Contains(g.ep.Authorization, "?") {
		sep = "&"
	}
	return g.ep.Authorization + sep + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// VerifyIDToken refuses: GitHub has no ID token, so the native sign-in does not
// apply to it.
func (g *github) VerifyIDToken(context.Context, ClientConfig, string, string) (Claims, error) {
	return Claims{}, invalid("github has no ID token")
}

func (g *github) Exchange(ctx context.Context, cfg ClientConfig, code, redirectURI, verifier, _ string) (Claims, error) {
	if cfg.ClientID == "" || len(cfg.ClientSecret) == 0 {
		return Claims{}, ErrBadClient
	}
	access, err := g.accessToken(ctx, cfg, code, redirectURI, verifier)
	if err != nil {
		return Claims{}, err
	}
	var u struct {
		ID   json.Number `json:"id"`
		Name *string     `json:"name"`
	}
	if err := g.api(ctx, access, "/user", &u); err != nil {
		return Claims{}, err
	}
	id, err := strconv.ParseInt(u.ID.String(), 10, 64)
	if err != nil || id <= 0 || id > maxGitHubID {
		return Claims{}, unavailableClass(egress.BadResponse, "the account has no valid id")
	}
	c := Claims{Subject: strconv.FormatInt(id, 10), Expires: time.Time{}}
	if u.Name != nil {
		c.Name = cleanName(*u.Name)
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	err = g.api(ctx, access, "/user/emails?per_page="+strconv.Itoa(emailsPerPage), &emails)
	var st *apiStatus
	switch {
	case errors.As(err, &st) && (st.code == http.StatusNotFound || st.code == http.StatusForbidden):
		// The token has no right to the addresses: the person has none that
		// counts. A known identity still signs in.
		return c, nil
	case err != nil:
		return Claims{}, err
	}
	for _, e := range emails {
		if !e.Primary {
			continue
		}
		if strings.TrimSpace(e.Email) != "" {
			c.Email = identity.Normalize(e.Email)
			c.EmailVerified = e.Verified
		}
		break
	}
	return c, nil
}

// accessToken trades the code for the access token. GitHub answers 200 with an
// error field for most refusals.
func (g *github) accessToken(ctx context.Context, cfg ClientConfig, code, redirectURI, verifier string) (string, error) {
	form := url.Values{
		"client_id":     {cfg.ClientID},
		"client_secret": {string(cfg.ClientSecret)},
		"code":          {code},
		"redirect_uri":  {redirectURI},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	req, err := http.NewRequest(http.MethodPost, g.ep.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", unavailable("bad request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.fetch.do(ctx, "token", req, maxTokenBody)
	if err != nil {
		return "", err
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	parsed := json.Unmarshal(resp.body, &tr) == nil
	switch {
	case resp.status >= 500 || resp.status == http.StatusTooManyRequests:
		return "", unavailableClass(egress.BadResponse, "token endpoint status %d", resp.status)
	case resp.status != http.StatusOK && resp.status != http.StatusBadRequest && resp.status != http.StatusUnauthorized && resp.status != http.StatusForbidden:
		return "", unavailableClass(egress.BadResponse, "token endpoint status %d", resp.status)
	case !parsed:
		return "", unavailableClass(egress.BadResponse, "token answer is not valid")
	case tr.Error == "incorrect_client_credentials" || tr.Error == "invalid_client" || tr.Error == "unauthorized_client":
		return "", ErrBadClient
	case tr.Error != "" || resp.status != http.StatusOK:
		return "", ErrBadGrant
	case tr.AccessToken == "":
		return "", unavailableClass(egress.BadResponse, "token answer has no access token")
	}
	return tr.AccessToken, nil
}

// apiStatus is the status of an answer of the API that is not 200. Only the
// number is kept, never the text.
type apiStatus struct{ code int }

func (e *apiStatus) Error() string { return "github api status " + strconv.Itoa(e.code) }

// api reads one document of the API into out. A refusal of the token is
// ErrBadGrant; another status other than 200 is an apiStatus (for 403 and 404)
// or ErrUnavailable.
func (g *github) api(ctx context.Context, access, path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, g.ep.API+path, nil)
	if err != nil {
		return unavailable("bad request")
	}
	req.Header.Set("Authorization", "Bearer "+access)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "tugra")
	resp, err := g.fetch.do(ctx, "api", req, maxGitHubBody)
	if err != nil {
		return err
	}
	switch {
	case resp.status == http.StatusUnauthorized:
		return ErrBadGrant
	case resp.status == http.StatusForbidden || resp.status == http.StatusNotFound:
		return &apiStatus{resp.status}
	case resp.status != http.StatusOK:
		return unavailableClass(egress.BadResponse, "api status %d", resp.status)
	}
	dec := json.NewDecoder(bytes.NewReader(resp.body))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return unavailableClass(egress.BadResponse, "api answer is not valid")
	}
	return nil
}
