package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

const (
	tenant      = "acme"
	redirectURI = "http://127.0.0.1:9/callback"
)

// env holds the settings of a run.
type env struct {
	base        string // public URL of Tugra, without a trailing slash
	provisioner string
	backend     string
	web         string
	password    string
}

func loadEnv() (env, error) {
	e := env{
		base:        strings.TrimRight(os.Getenv("BENCH_URL"), "/"),
		provisioner: os.Getenv("PROVISIONER_SECRET"),
		backend:     os.Getenv("BACKEND_SECRET"),
		web:         os.Getenv("WEB_SECRET"),
		password:    os.Getenv("BENCH_PASSWORD"),
	}
	if e.base == "" || e.provisioner == "" || e.backend == "" || e.web == "" || e.password == "" {
		return e, errors.New("set BENCH_URL, PROVISIONER_SECRET, BACKEND_SECRET, WEB_SECRET and BENCH_PASSWORD (scripts/bench/run.sh does)")
	}
	return e, nil
}

func (e env) issuer() string { return e.base + "/t/" + tenant }

func userLogin(i int) string { return fmt.Sprintf("user%05d@bench.test", i) }

// newHTTP returns a client that does not follow redirects. Its pool is sized
// for the number of workers.
func newHTTP(workers int, jar bool) *http.Client {
	tr := &http.Transport{MaxIdleConns: workers * 2, MaxIdleConnsPerHost: workers * 2, IdleConnTimeout: time.Minute}
	c := &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if jar {
		c.Jar, _ = cookiejar.New(nil)
	}
	return c
}

// do sends the request and returns the status and the body.
func do(c *http.Client, req *http.Request) (int, []byte, error) {
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

func postJSON(ctx context.Context, c *http.Client, url, user, secret string, body any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.SetBasicAuth(user, secret)
	}
	return do(c, req)
}

func postForm(ctx context.Context, c *http.Client, endpoint, user, secret string, form url.Values) (int, []byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, secret)
	}
	return do(c, req)
}

// tokens is the part of a token response that the scenarios use.
type tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Status  string `json:"status"`
}

func parseTokens(status int, body []byte, err error) (tokens, error) {
	var t tokens
	if err != nil {
		return t, err
	}
	if status != http.StatusOK {
		return t, fmt.Errorf("status %d: %.200s", status, body)
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return t, err
	}
	if t.Access == "" {
		return t, fmt.Errorf("no access token: %.200s", body)
	}
	return t, nil
}

// signIn is the direct API of the client "backend". ip is the address of the
// end user, as the API wants it for its rate limit.
func (e env) signIn(ctx context.Context, c *http.Client, login, ip string) (tokens, error) {
	return parseTokens(postJSON(ctx, c, e.issuer()+"/sign-in", "backend", e.backend,
		map[string]string{"login": login, "password": e.password, "ip": ip}))
}

func (e env) refresh(ctx context.Context, c *http.Client, refresh string) (tokens, error) {
	return parseTokens(postForm(ctx, c, e.issuer()+"/oauth/token", "backend", e.backend,
		url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}))
}

func (e env) clientCredentials(ctx context.Context, c *http.Client) (tokens, error) {
	return parseTokens(postForm(ctx, c, e.issuer()+"/oauth/token", "backend", e.backend,
		url.Values{"grant_type": {"client_credentials"}}))
}

var csrfField = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// authorize starts the code flow of the client "web". The client has a cookie
// jar: the first call signs the user in on the page, later calls find the
// single sign-on session and get a code at once.
func (e env) authorize(ctx context.Context, c *http.Client, login string) (string, error) {
	q := url.Values{
		"client_id": {"web"}, "redirect_uri": {redirectURI}, "response_type": {"code"},
		"scope": {"openid profile offline_access"}, "state": {"s"},
	}
	next := e.issuer() + "/authorize?" + q.Encode()
	for range 6 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
			if err != nil {
				return "", err
			}
			if strings.HasPrefix(loc.String(), redirectURI) {
				code := loc.Query().Get("code")
				if code == "" {
					return "", fmt.Errorf("no code in %s", loc.Query().Get("error"))
				}
				return code, nil
			}
			next = loc.String()
		case resp.StatusCode == http.StatusOK && csrfField.Match(body):
			form := url.Values{
				"csrf": {csrfField.FindStringSubmatch(string(body))[1]}, "login": {login}, "password": {e.password},
				"request": {resp.Request.URL.Query().Get("request")},
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.issuer()+"/login", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", e.base) // the page refuses a form from another origin
			resp, err := c.Do(req)
			if err != nil {
				return "", err
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			loc, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
			if resp.StatusCode < 300 || resp.StatusCode >= 400 || err != nil {
				return "", fmt.Errorf("sign-in page answered %d", resp.StatusCode)
			}
			if strings.HasPrefix(loc.String(), redirectURI) {
				return loc.Query().Get("code"), nil
			}
			next = loc.String()
		default:
			return "", fmt.Errorf("authorize answered %d: %.120s", resp.StatusCode, body)
		}
	}
	return "", errors.New("too many redirects")
}

// exchange trades a code for tokens.
func (e env) exchange(ctx context.Context, c *http.Client, code string) (tokens, error) {
	return parseTokens(postForm(ctx, c, e.issuer()+"/oauth/token", "web", e.web,
		url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}}))
}

// openSession gives a client with a single sign-on session of the user, and
// the first tokens of the code flow.
func (e env) openSession(ctx context.Context, login string) (*http.Client, tokens, error) {
	c := newHTTP(2, true)
	code, err := e.authorize(ctx, c, login)
	if err != nil {
		return nil, tokens{}, err
	}
	t, err := e.exchange(ctx, c, code)
	return c, t, err
}

// managementReads gives the op of one worker of the management API: a page of
// the users of the tenant, then one of them. The token is made once, it lives
// longer than a run.
func (e env) managementReads(ctx context.Context, c *http.Client) (op, error) {
	st, body, err := postForm(ctx, c, e.base+"/system/oauth/token", "provisioner", e.provisioner,
		url.Values{"grant_type": {"client_credentials"}, "audience": {"tugra"}})
	t, err := parseTokens(st, body, err)
	if err != nil {
		return nil, fmt.Errorf("management token: %w", err)
	}
	get := func(ctx context.Context, path string) ([]byte, error) {
		req, err := newGet(ctx, e.base+"/api/v1/tenants/"+tenant+path)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+t.Access)
		status, body, err := do(c, req)
		return body, expect(status, body, err)
	}
	first, err := get(ctx, "/users?limit=50")
	if err != nil {
		return nil, err
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(first, &page); err != nil || len(page.Items) == 0 {
		return nil, fmt.Errorf("no users in %.200s", first)
	}
	var n atomic.Uint64
	return func(ctx context.Context) error {
		if _, err := get(ctx, "/users?limit=50"); err != nil {
			return err
		}
		_, err := get(ctx, "/users/"+page.Items[int(n.Add(1))%len(page.Items)].ID)
		return err
	}, nil
}

func jsonBytes(v any) (io.Reader, error) {
	b, err := json.Marshal(v)
	return bytes.NewReader(b), err
}

func newGet(ctx context.Context, u string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
}
