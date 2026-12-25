package saml

import (
	"context"
	"io"
	"net/http"
	"regexp"

	"github.com/tugrahq/tugra/internal/egress"
)

// Fetcher gets the metadata of an identity provider from an address that an
// administrator named. Every request goes through package egress with the
// purpose saml: https on port 443 at a public host, no redirect, no proxy, at
// most MaxMetadata bytes and five seconds.
type Fetcher struct {
	opts   egress.Options
	client *http.Client
}

// NewFetcher returns a Fetcher. policy is outbound_allowed_hosts; observe is
// told the outcome of every request (it may be nil); resolver replaces the
// system resolver, for tests.
func NewFetcher(policy *egress.Policy, observe func(purpose string, class egress.Class), resolver egress.Resolver) *Fetcher {
	o := egress.Options{Purpose: "saml", Policy: policy, MaxBody: MaxMetadata, Observe: observe, Resolver: resolver}
	return &Fetcher{opts: o, client: egress.NewClient(o)}
}

// CheckURL answers at once, with no request, whether an address could be
// fetched at all. The error is an *egress.Error.
func (f *Fetcher) CheckURL(raw string) error { return egress.CheckURL(raw, f.opts) }

// addressShape is the shape of an address that Fetch sends a request to: an
// http or https address with a host and no user name. egress.CheckURL decides
// which hosts are allowed; this is a second, plain check of the text.
var addressShape = regexp.MustCompile(`^https?://[^/?#@\s]+([/?#]\S*)?$`)

// Fetch returns the document at raw. The error holds an *egress.Error, which
// egress.ClassOf reads; it has no status, no body and no address.
func (f *Fetcher) Fetch(ctx context.Context, raw string) ([]byte, error) {
	if err := f.CheckURL(raw); err != nil {
		return nil, err
	}
	if !addressShape.MatchString(raw) {
		return nil, &egress.Error{Class: egress.BlockedScheme}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, &egress.Error{Class: egress.BlockedScheme}
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &egress.Error{Class: egress.BadResponse}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return body, nil
}
