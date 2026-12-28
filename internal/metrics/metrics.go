// Package metrics exposes what the service does in the Prometheus format. The
// labels have a fixed set of values: routes are the patterns of the router, not
// the paths that were asked for, so nobody can make the series grow by sending
// requests.
package metrics

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/tugrahq/tugra/internal/egress"
)

// Metrics holds the collectors of one service.
type Metrics struct {
	registry *prometheus.Registry
	requests *prometheus.CounterVec
	duration *prometheus.HistogramVec
	events   *prometheus.CounterVec
	emails   *prometheus.CounterVec
	sms      *prometheus.CounterVec
	idp      *prometheus.HistogramVec
	social   *prometheus.CounterVec
	notify   *prometheus.CounterVec
	native   *prometheus.CounterVec
	egress   *prometheus.CounterVec
	scim     *prometheus.CounterVec
	logouts  *prometheus.CounterVec
	pats     *prometheus.CounterVec
	unusual  *prometheus.CounterVec
}

// New returns the metrics of a service that uses pool. pool may be nil.
func New(pool *pgxpool.Pool) *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_http_requests_total", Help: "HTTP requests by route, method and status code."},
			[]string{"route", "method", "code"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "tugra_http_request_duration_seconds", Help: "Time to answer an HTTP request, by route.",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}},
			[]string{"route"}),
		events: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_audit_events_total", Help: "Audit events by action and outcome: sign-ins, token requests, changes."},
			[]string{"action", "outcome"}),
		emails: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_emails_total", Help: "Queued emails by what happened to them."},
			[]string{"outcome"}),
		sms: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_sms_total", Help: "Queued text messages by what happened to them."},
			[]string{"outcome"}),
		idp: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "tugra_idp_request_duration_seconds", Help: "Time of requests to the identity providers, by provider and endpoint.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10}},
			[]string{"provider", "endpoint"}),
		social: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_social_sign_ins_total", Help: "Sign-ins with an identity provider by provider and result."},
			[]string{"provider", "result"}),
		notify: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_social_notifications_total", Help: "Server-to-server notifications of Apple by event and result."},
			[]string{"event", "result"}),
		native: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_social_native_sign_ins_total", Help: "Native sign-ins with an ID token of Google and Apple by provider and result."},
			[]string{"provider", "result"}),
		egress: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_outbound_requests_total", Help: "Requests to URLs that administrators supplied, by purpose and class."},
			[]string{"purpose", "class"}),
		scim: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_scim_operations_total", Help: "SCIM requests by resource, operation and result."},
			[]string{"resource", "operation", "result"}),
		logouts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_backchannel_logouts_total", Help: "Back-channel logout tokens by what happened to them."},
			[]string{"outcome"}),
		pats: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_personal_access_token_uses_total", Help: "Requests with a personal access token by result."},
			[]string{"result"}),
		unusual: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "tugra_unusual_sign_ins_total", Help: "Sign-ins from a context that the user had not used before, by the action of the tenant."},
			[]string{"action"}),
	}
	m.registry.MustRegister(m.requests, m.duration, m.events, m.emails, m.sms, m.idp, m.social, m.notify, m.native, m.egress, m.scim, m.logouts, m.pats, m.unusual,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	if pool != nil {
		m.registry.MustRegister(poolCollector{pool})
	}
	return m
}

// ReportPendingReencryption adds the number of stored values that are not
// encrypted with the current key. pending is asked at every scrape.
func (m *Metrics) ReportPendingReencryption(pending func(context.Context) (int64, error)) {
	m.registry.MustRegister(pendingCollector(pending))
}

// ReportBackchannelQueue adds the number of back-channel logouts that wait to be
// sent. depth is asked at every scrape.
func (m *Metrics) ReportBackchannelQueue(depth func(context.Context) (int64, error)) {
	m.registry.MustRegister(queueCollector(depth))
}

// ReportSAMLSigningCertExpiry adds the seconds until the earliest end of an
// active SAML signing certificate, negative once one has ended. seconds is asked
// at every scrape; ok false (no tenant has a key) leaves the series out.
func (m *Metrics) ReportSAMLSigningCertExpiry(seconds func(context.Context) (float64, bool, error)) {
	m.registry.MustRegister(samlExpiryCollector(seconds))
}

// Handler serves the metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// Event counts an audit event.
func (m *Metrics) Event(action, outcome string) { m.events.WithLabelValues(action, outcome).Inc() }

// Email counts n queued emails with an outcome.
func (m *Metrics) Email(outcome string, n int) {
	m.emails.WithLabelValues(outcome).Add(float64(n))
}

// Backchannel counts n back-channel logouts with an outcome: sent, retried,
// failed, expired or dropped. Anything else is counted as "other", so the labels
// stay a fixed set.
func (m *Metrics) Backchannel(outcome string, n int) {
	if !slices.Contains([]string{"sent", "retried", "failed", "expired", "dropped"}, outcome) {
		outcome = "other"
	}
	m.logouts.WithLabelValues(outcome).Add(float64(n))
}

// SMS counts n queued text messages with an outcome.
func (m *Metrics) SMS(outcome string, n int) {
	m.sms.WithLabelValues(outcome).Add(float64(n))
}

// idpProviders are the values of the label provider: the fixed providers and the
// type of the generic ones.
var idpProviders = []string{"google", "apple", "microsoft", "github", "oidc", "saml"}

// IDPRequest times a request to an identity provider. provider is one of
// idpProviders and endpoint is token, jwks or api (GitHub); anything else is counted as "other", so
// the labels stay a fixed set.
func (m *Metrics) IDPRequest(provider, endpoint string, d time.Duration) {
	if !slices.Contains(idpProviders, provider) {
		provider = "other"
	}
	if endpoint != "token" && endpoint != "jwks" && endpoint != "api" {
		endpoint = "other"
	}
	m.idp.WithLabelValues(provider, endpoint).Observe(d.Seconds())
}

// SocialSignIn counts the end of a sign-in with a provider. result is success
// or one of the reasons of docs/installation.md; anything else is counted as
// "other", so the labels stay a fixed set.
func (m *Metrics) SocialSignIn(provider, result string) {
	if !slices.Contains(idpProviders, provider) {
		provider = "other"
	}
	if !slices.Contains(socialResults, result) {
		result = "other"
	}
	m.social.WithLabelValues(provider, result).Inc()
}

// SocialNativeSignIn counts a request of a backend with the ID token of an app.
// result is success, mfa_required or one of the reasons of docs/installation.md;
// anything else is counted as "other", so the labels stay a fixed set.
func (m *Metrics) SocialNativeSignIn(provider, result string) {
	if !slices.Contains(idpProviders, provider) {
		provider = "other"
	}
	if !slices.Contains(socialNativeResults, result) {
		result = "other"
	}
	m.native.WithLabelValues(provider, result).Inc()
}

// SocialNotification counts a server-to-server notification of Apple. event is
// one of the types that Apple sends, unknown, or empty for a request that was
// not a valid event; result is one of socialNotificationResults. Anything else
// is counted as "other", so the labels stay a fixed set.
func (m *Metrics) SocialNotification(event, result string) {
	if !slices.Contains([]string{"consent-revoked", "account-delete", "email-disabled", "email-enabled", "unknown"}, event) {
		event = "none"
	}
	if !slices.Contains(socialNotificationResults, result) {
		result = "other"
	}
	m.notify.WithLabelValues(event, result).Inc()
}

var socialNotificationResults = []string{"handled", "replayed", "stale", "invalid", "rate_limited", "provider_unavailable", "error"}

var socialNativeResults = []string{
	"success", "mfa_required", "nonce_invalid", "token_invalid", "token_replayed", "provider_unavailable", "provider_disabled",
	"email_missing", "email_not_verified", "sign_up_disabled", "user_not_usable", "domain_not_allowed", "rate_limited",
}

// EgressRequest counts a request that internal/egress sent, or refused. class
// is "ok" when "" is given, or one of the classes of that package; purpose is
// one of egressPurposes. Anything else is counted as "other", so the labels
// stay a fixed set. Its signature is that of egress.Options.Observe.
func (m *Metrics) EgressRequest(purpose string, class egress.Class) {
	if !slices.Contains(egressPurposes, purpose) {
		purpose = "other"
	}
	c := string(class)
	switch class {
	case "":
		c = "ok"
	case egress.BlockedAddress, egress.BlockedScheme, egress.TooLarge, egress.Timeout, egress.Unreachable, egress.BadResponse:
	default:
		c = "other"
	}
	m.egress.WithLabelValues(purpose, c).Inc()
}

// egressPurposes are the callers of internal/egress. A new caller adds its
// name here.
var egressPurposes = []string{"logout", "oidc", "saml", "ldap", "sms"}

// SCIMOperation counts a SCIM request. The values come from a fixed set; anything
// else is counted as "other", so the labels stay a fixed set.
func (m *Metrics) SCIMOperation(resource, operation, result string) {
	pick := func(v string, allowed ...string) string {
		if slices.Contains(allowed, v) {
			return v
		}
		return "other"
	}
	m.scim.WithLabelValues(
		pick(resource, "user", "group", "discovery"),
		pick(operation, "list", "get", "create", "replace", "patch", "delete"),
		pick(result, "success", "invalid", "denied", "not_found", "conflict", "error"),
	).Inc()
}

// PersonalTokenUse counts a request with a personal access token. The values
// come from a fixed set; anything else is counted as "other".
func (m *Metrics) PersonalTokenUse(result string) {
	if !slices.Contains([]string{"success", "invalid", "expired", "disabled", "rate_limited"}, result) {
		result = "other"
	}
	m.pats.WithLabelValues(result).Inc()
}

// UnusualSignIn counts a sign-in that the detector found unusual. action is the
// setting of the tenant, notify or step_up; anything else is counted as
// "other", so the labels stay a fixed set.
func (m *Metrics) UnusualSignIn(action string) {
	if action != "notify" && action != "step_up" {
		action = "other"
	}
	m.unusual.WithLabelValues(action).Inc()
}

var socialResults = []string{
	"success", "state_invalid", "binding_failed", "provider_denied", "provider_unavailable", "token_invalid",
	"email_missing", "email_not_verified", "sign_up_disabled", "user_not_usable", "domain_not_allowed",
	"rate_limited", "mfa_failed", "sign_in_not_fresh", "account_exists", "account_privileged", "issuer_changed",
	"signature_invalid", "response_invalid", "assertion_invalid", "assertion_replayed",
}

// Middleware counts and times the requests that next answers.
func (m *Metrics) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &recorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		m.requests.WithLabelValues(route, methodLabel(r.Method), strconv.Itoa(rec.code)).Inc()
		m.duration.WithLabelValues(route).Observe(time.Since(start).Seconds())
	})
}

// methodLabel keeps the label to a fixed set: a client can send any method.
func methodLabel(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	}
	return "other"
}

type recorder struct {
	http.ResponseWriter
	code        int
	wroteHeader bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.code, r.wroteHeader = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the real writer.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// poolCollector reports the database connections.
type poolCollector struct{ pool *pgxpool.Pool }

var (
	connections = prometheus.NewDesc("tugra_db_connections", "Database connections by state.", []string{"state"}, nil)
	acquires    = prometheus.NewDesc("tugra_db_acquires_total", "Connections taken from the pool.", nil, nil)
	waited      = prometheus.NewDesc("tugra_db_acquires_waited_total", "Connections taken only after waiting for one.", nil, nil)
)

func (poolCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- connections
	ch <- acquires
	ch <- waited
}

func (c poolCollector) Collect(ch chan<- prometheus.Metric) {
	s := c.pool.Stat()
	ch <- prometheus.MustNewConstMetric(connections, prometheus.GaugeValue, float64(s.AcquiredConns()), "in_use")
	ch <- prometheus.MustNewConstMetric(connections, prometheus.GaugeValue, float64(s.IdleConns()), "idle")
	ch <- prometheus.MustNewConstMetric(connections, prometheus.GaugeValue, float64(s.MaxConns()), "max")
	ch <- prometheus.MustNewConstMetric(acquires, prometheus.CounterValue, float64(s.AcquireCount()))
	ch <- prometheus.MustNewConstMetric(waited, prometheus.CounterValue, float64(s.EmptyAcquireCount()))
}

// pendingCollector reports the progress of a key rotation.
type pendingCollector func(context.Context) (int64, error)

var pendingDesc = prometheus.NewDesc("tugra_encryption_values_pending",
	"Stored values that are not encrypted with the current encryption key.", nil, nil)

func (pendingCollector) Describe(ch chan<- *prometheus.Desc) { ch <- pendingDesc }

func (c pendingCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Without the database there is no number: leave the series out, so that
	// nobody reads a zero and removes a key that is still needed.
	if n, err := c(ctx); err == nil {
		ch <- prometheus.MustNewConstMetric(pendingDesc, prometheus.GaugeValue, float64(n))
	}
}

// queueCollector reports how many back-channel logouts wait.
type queueCollector func(context.Context) (int64, error)

var queueDesc = prometheus.NewDesc("tugra_backchannel_logout_queue_depth",
	"Back-channel logout tokens that wait to be sent, in all tenants.", nil, nil)

func (queueCollector) Describe(ch chan<- *prometheus.Desc) { ch <- queueDesc }

func (c queueCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Without the database there is no number: leave the series out, so that an
	// empty queue is not read from a zero.
	if n, err := c(ctx); err == nil {
		ch <- prometheus.MustNewConstMetric(queueDesc, prometheus.GaugeValue, float64(n))
	}
}

// samlExpiryCollector reports how long the SAML signing certificates last.
type samlExpiryCollector func(context.Context) (float64, bool, error)

var samlExpiryDesc = prometheus.NewDesc("tugra_saml_signing_cert_expiry_seconds",
	"Seconds until the earliest end of an active SAML signing certificate of any tenant; negative when one has ended.", nil, nil)

func (samlExpiryCollector) Describe(ch chan<- *prometheus.Desc) { ch <- samlExpiryDesc }

func (c samlExpiryCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if v, ok, err := c(ctx); err == nil && ok {
		ch <- prometheus.MustNewConstMetric(samlExpiryDesc, prometheus.GaugeValue, v)
	}
}
