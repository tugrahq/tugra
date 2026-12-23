package idp

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Limits of the requests to a provider.
const (
	requestTimeout = 10 * time.Second
	connectTimeout = 5 * time.Second
	maxTokenBody   = 1 << 20   // 1 MB
	maxJWKSBody    = 256 << 10 // 256 KB
)

// NewClient returns the HTTP client for the providers: 10 seconds in total,
// 5 seconds to connect and for TLS, TLS 1.2 or higher, no redirects, and the
// proxy settings of the environment (HTTPS_PROXY).
func NewClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tr.DialContext = (&net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = connectTimeout
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.ForceAttemptHTTP2 = true
	tr.MaxIdleConns = 10
	tr.MaxIdleConnsPerHost = 4
	return &http.Client{Transport: tr, Timeout: requestTimeout, CheckRedirect: noRedirect}
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// hardened returns a copy of c that has the timeout and the redirect rule of
// this package. A nil client becomes NewClient().
func hardened(c *http.Client) *http.Client {
	if c == nil {
		return NewClient()
	}
	cp := *c
	if cp.Timeout <= 0 || cp.Timeout > requestTimeout {
		cp.Timeout = requestTimeout
	}
	cp.CheckRedirect = noRedirect
	return &cp
}

// fetcher makes the requests of one provider: host allowlist, no redirects,
// JSON only, a cap on the body, and the duration reported.
type fetcher struct {
	client   *http.Client
	provider string
	hosts    []string
	observe  Observer
}

func newFetcher(c *http.Client, provider string, hosts []string, o Observer) *fetcher {
	return &fetcher{client: hardened(c), provider: provider, hosts: hosts, observe: o}
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, a...))
}

// allowed checks the URL before any request goes out.
func (f *fetcher) allowed(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, unavailable("bad URL")
	}
	if u.Scheme != "https" && (!fakeBuild || u.Scheme != "http") {
		return nil, unavailable("URL is not https")
	}
	if !slices.Contains(f.hosts, u.Host) {
		return nil, unavailable("host is not allowed")
	}
	return u, nil
}

// do sends req. endpoint is "token" or "jwks", for the metric. A redirect, a
// body above max bytes and a content type that is not JSON are ErrUnavailable;
// every status is returned to the caller.
func (f *fetcher) do(ctx context.Context, endpoint string, req *http.Request, max int64) (*response, error) {
	if _, err := f.allowed(req.URL.String()); err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	req.Header.Set("Accept", "application/json")
	start := time.Now()
	if f.observe != nil {
		defer func() { f.observe(f.provider, endpoint, time.Since(start)) }()
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, unavailable("request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, unavailable("redirect")
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		return nil, unavailable("answer is not JSON")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, unavailable("reading the answer failed")
	}
	if int64(len(body)) > max {
		return nil, unavailable("answer is too large")
	}
	return &response{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// get fetches a document; any status other than 200 is ErrUnavailable.
func (f *fetcher) get(ctx context.Context, endpoint, raw string, max int64) (*response, error) {
	u, err := f.allowed(raw)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, unavailable("bad request")
	}
	r, err := f.do(ctx, endpoint, req, max)
	if err != nil {
		return nil, err
	}
	if r.status != http.StatusOK {
		return nil, unavailable("status %d", r.status)
	}
	return r, nil
}
