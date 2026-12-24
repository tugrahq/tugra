package api

import (
	"errors"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
)

func TestBackchannelAddressFollowsTheOutboundPolicy(t *testing.T) {
	policy := func(entries []string, loopback bool) *API {
		p, err := egress.ParsePolicy(entries, loopback)
		if err != nil {
			t.Fatal(err)
		}
		return (&API{}).WithOutbound(p)
	}
	check := func(a *API, uri string) error {
		return a.checkBackchannelURI(directory.Client{BackchannelLogoutURI: uri})
	}
	if err := check(&API{}, ""); err != nil {
		t.Errorf("no address: %v", err)
	}
	if err := check(&API{}, "https://app.example.com/out"); err != nil {
		t.Errorf("the default rule refuses a public https address: %v", err)
	}
	for _, uri := range []string{"http://127.0.0.1:9000/out", "https://app.internal/out", "https://app.example.com:8443/out"} {
		if err := check(&API{}, uri); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", uri, err)
		}
	}
	// The loopback flag and the allow list are the operator's.
	if err := check(policy(nil, true), "http://127.0.0.1:9000/out"); err != nil {
		t.Errorf("loopback allowed: %v", err)
	}
	a := policy([]string{"app.internal", "sso.example.com:8443"}, false)
	for _, uri := range []string{"https://app.internal/out", "https://sso.example.com:8443/out"} {
		if err := check(a, uri); err != nil {
			t.Errorf("%s: %v", uri, err)
		}
	}
	if err := check(a, "https://sso.example.com:9443/out"); err == nil {
		t.Error("a port that is not listed")
	}
	if outboundReason(egress.BlockedAddress) == outboundReason(egress.BlockedScheme) || outboundReason("x") == "" {
		t.Error("reasons")
	}
}
