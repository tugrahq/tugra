package api

import (
	"fmt"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
)

// WithOutbound sets the installation rule for requests to addresses that
// administrators supply (internal/egress). Without it the default rule holds:
// https only, no address of a private network.
func (a *API) WithOutbound(p *egress.Policy) *API {
	a.outbound = p
	return a
}

// checkBackchannelURI applies the rule of internal/egress to the logout address
// of a client at the time it is saved: it is called again at every request.
func (a *API) checkBackchannelURI(cl directory.Client) error {
	if cl.BackchannelLogoutURI == "" {
		return nil
	}
	if err := egress.CheckURL(cl.BackchannelLogoutURI, egress.Options{Policy: a.outbound}); err != nil {
		return fmt.Errorf("%w: backchannel_logout_uri: %s", directory.ErrInvalid, outboundReason(egress.ClassOf(err)))
	}
	return nil
}

// outboundReason says in words what a class of internal/egress means for a URL
// that is saved. It does not tell more than the class.
func outboundReason(c egress.Class) string {
	switch c {
	case egress.BlockedScheme:
		return "needs https, with no user information and no fragment"
	case egress.BlockedAddress:
		return "the host or the port is not allowed for outgoing requests (the operator can allow a host)"
	}
	return "not allowed for outgoing requests"
}
