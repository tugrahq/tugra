package samlidp

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
)

// Endpoint serves the pages of the identity provider.
type Endpoint struct {
	Service  *Service
	Limiter  *ratelimit.Limiter
	ClientIP *clientip.Resolver
	Logger   *slog.Logger

	// PublicURL is TUGRA_PUBLIC_URL, for the issuer of a response that is not
	// made inside a request to the single sign-on address.
	PublicURL string
	// What the single sign-on service needs. Without Logins it is not served.
	Logins   *login.Store
	Sessions *sso.Service
	Second   *login.SecondFactor
	// Watch, if set, makes a session that would be reused be confirmed again in
	// a context that the user has not used before (the setting step_up).
	Watch *suspicious.Detector
	Audit *audit.Recorder
	// Now replaces the clock, for tests.
	Now func() time.Time
}

// Metadata serves GET <issuer>/saml/<client>/idp-metadata: the metadata of
// Tugra for one application. It is public and holds no secret: the entity id,
// the address of the single sign-on service and the certificates. A client that
// does not exist and one that is turned off answer alike.
func (e *Endpoint) Metadata(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	id := r.PathValue("client")
	notFound := func() { page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page")) }
	if !e.allow(w, r, tenant) {
		return
	}
	if id == "" || len(id) > 64 {
		notFound()
		return
	}
	doc, err := e.Service.Metadata(r.Context(), tenant, issuerURL, id)
	if errors.Is(err, directory.ErrNotFound) {
		notFound()
		return
	}
	if err != nil {
		e.Logger.Error("cannot make the metadata of the SAML identity provider", "tenant", logsafe.Clean(tenant), "error", err.Error())
		page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(doc)
}

func (e *Endpoint) allow(w http.ResponseWriter, r *http.Request, tenant string) bool {
	_, err := e.Limiter.Allow(r.Context(), ratelimit.SAMLSSO, tenant, ratelimit.Subjects{Source: e.ClientIP.Addr(r)})
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		page.Error(w, http.StatusTooManyRequests, i18n.M("common.too_many_requests"), i18n.M("common.wait"))
	default:
		e.Logger.Error("cannot count a SAML request", "tenant", logsafe.Clean(tenant), "error", err.Error())
		page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
	}
	return false
}
