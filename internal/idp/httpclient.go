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

	"github.com/tugrahq/tugra/internal/egress"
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
	// egress, if set, makes the fetcher check URLs by the rules of package
	// egress and not by hosts. The client is then one of egress.NewClient, which
	// checks the address of every connection.
	egress *egress.Options
}

func newFetcher(c *http.Client, provider string, hosts []string, o Observer) *fetcher {
	return &fetcher{client: hardened(c), provider: provider, hosts: hosts, observe: o}
}

// newEgressFetcher is the fetcher of a provider that an administrator named:
// every URL and every connection goes through package egress.
func newEgressFetcher(c *http.Client, o egress.Options, observe Observer) *fetcher {
	return &fetcher{client: c, provider: "oidc", observe: observe, egress: &o}
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func unavailable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnavailable, fmt.Sprintf(format, a...))
}

// unavailableClass is unavailable with the class of the failure, which
// egress.ClassOf reads. Only the class is kept, never the text of the cause.
func unavailableClass(c egress.Class, format string, a ...any) error {
	return fmt.Errorf("%w: %s: %w", ErrUnavailable, fmt.Sprintf(format, a...), &egress.Error{Class: c})
}

// allowed checks the URL before any request goes out.
func (f *fetcher) allowed(raw string) (*url.URL, error) {
	if f.egress != nil {
		if err := egress.CheckURL(raw, *f.egress); err != nil {
			return nil, unavailableClass(egress.ClassOf(err), "URL is not allowed")
		}
		return url.Parse(raw)
	}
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
		return nil, unavailableClass(egress.ClassOf(err), "request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, unavailableClass(egress.BadResponse, "redirect")
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || (mt != "application/json" && !strings.HasSuffix(mt, "+json")) {
		return nil, unavailableClass(egress.BadResponse, "answer is not JSON")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, unavailableClass(egress.ClassOf(err), "reading the answer failed")
	}
	if int64(len(body)) > max {
		return nil, unavailableClass(egress.TooLarge, "answer is too large")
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
		return nil, unavailableClass(egress.BadResponse, "status %d", r.status)
	}
	return r, nil
}
