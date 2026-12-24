package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type redirectKey struct{}

// WithRedirects lets one request follow up to max redirects. Every hop is
// checked like the first request: scheme, user info, port and address. Without
// it a redirect is an error of class BadResponse.
func WithRedirects(ctx context.Context, max int) context.Context {
	return context.WithValue(ctx, redirectKey{}, max)
}

// ClassOf returns the class of an error of a request made with this package,
// or of the dialer. It is "" for nil. An error that is not one of ours is a
// Timeout when it is a deadline, and Unreachable otherwise. It never reads the
// text of err.
func ClassOf(err error) Class {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Class
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return Timeout
	}
	return Unreachable
}

// NewClient returns an HTTP client for URLs that an administrator supplied.
// Make it once and keep it: it holds the connections. It has no proxy (a proxy
// would make the connection to an address nobody checked), TLS 1.2 or higher,
// the total timeout of the options, and no redirects unless a request carries
// WithRedirects. The error of a request is a *url.Error that holds an *Error
// (see ClassOf). A body that is bigger than MaxBody ends with an *Error of class
// TooLarge after MaxBody bytes; Content-Length above the limit fails the
// request. The status of the answer is the caller's: no *Error carries it. As
// with every net/http client, the response that comes with an error (after a
// refused redirect) has a closed body and must be ignored.
func NewClient(o Options) *http.Client {
	d := NewDialer(o)
	tr := &http.Transport{
		DialContext:            d.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    connectTimeout,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           10,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: &transport{o: o, next: tr},
		Timeout:   o.timeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			max, _ := req.Context().Value(redirectKey{}).(int)
			if len(via) > max {
				return &Error{BadResponse}
			}
			return nil // the next hop goes through transport, which checks the URL and the dialer the address
		},
	}
}

// CheckURL applies the rules that need no network to raw: https (or http to a
// loopback address when the policy allows it), no user info, no fragment, a
// host, an allowed port and a host name that is not local. It is for saving a
// URL, to answer at once. A request is checked again.
func CheckURL(raw string, o Options) error {
	u, err := url.Parse(raw)
	if err != nil || strings.Contains(raw, "#") {
		return &Error{BlockedScheme}
	}
	return checkURL(u, o)
}

func checkURL(u *url.URL, o Options) error {
	if u.User != nil || u.Fragment != "" || u.Host == "" || u.Opaque != "" || strings.Contains(u.String(), "#") {
		return &Error{BlockedScheme}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return &Error{BlockedScheme}
	}
	port := uint16(443)
	if u.Scheme == "http" {
		port = 80
	}
	if ps := u.Port(); ps != "" {
		var n int
		for _, c := range ps {
			if c < '0' || c > '9' || n > 65535 {
				return &Error{BlockedAddress}
			}
			n = n*10 + int(c-'0')
		}
		if n < 1 || n > 65535 {
			return &Error{BlockedAddress}
		}
		port = uint16(n)
	}
	p := o.Policy
	loopback := p.LoopbackHTTP() && (host == "localhost" || strings.HasSuffix(host, ".localhost") || isLoopbackLiteral(host))
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return &Error{BlockedScheme}
		}
	default:
		return &Error{BlockedScheme}
	}
	if !loopback && !o.portAllowed(port) && !p.portListed(host, port) {
		return &Error{BlockedAddress}
	}
	if blockedName(host) && !loopback && !p.hostAllowed(host, port) {
		return &Error{BlockedAddress}
	}
	return nil
}

type transport struct {
	o    Options
	next http.RoundTripper
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := checkURL(req.URL, t.o); err != nil {
		t.report(err)
		closeBody(req)
		return nil, err
	}
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		t.report(err)
		return nil, err
	}
	max := t.o.maxBody()
	if resp.ContentLength > max {
		_ = resp.Body.Close()
		err := &Error{TooLarge}
		t.report(err)
		return nil, err
	}
	resp.Body = &limitedBody{rc: resp.Body, left: max, done: t.report}
	return resp, nil
}

func (t *transport) report(err error) {
	if t.o.Observe != nil {
		t.o.Observe(t.o.Purpose, ClassOf(err))
	}
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// limitedBody reads at most left bytes and then fails with TooLarge. It tells
// the observer once, when the body ends, fails or is closed.
type limitedBody struct {
	rc   io.ReadCloser
	left int64
	done func(error)
	once sync.Once
	err  error
}

func (b *limitedBody) finish(err error) {
	b.once.Do(func() { b.done(err) })
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.left {
		n = int(b.left)
		b.left = 0
		b.err = &Error{TooLarge}
		b.finish(b.err)
		return n, b.err
	}
	b.left -= int64(n)
	if err != nil {
		if err != io.EOF { //nolint:errorlint // io.EOF is returned as is
			b.err = err
			b.finish(err)
		} else {
			b.finish(nil)
		}
	}
	return n, err
}

func (b *limitedBody) Close() error {
	b.finish(nil)
	return b.rc.Close()
}
