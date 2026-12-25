package metrics_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/metrics"
)

func scrape(t *testing.T, m *metrics.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, body)
	}
	return string(body)
}

func TestRequestsAreCountedByRoutePattern(t *testing.T) {
	m := metrics.New(nil)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /t/{tenant}/sign-in", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	mux.HandleFunc("GET /ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "fine") })
	h := m.Middleware(mux)
	for i := range 50 { // many tenants, one series
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", fmt.Sprintf("/t/tenant-%d/sign-in", i), nil))
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/ok", nil))
	for i := range 20 { // and many wrong paths, one series
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", fmt.Sprintf("/nothing/%d", i), nil))
	}
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_http_requests_total{code="418",method="GET",route="GET /t/{tenant}/sign-in"} 50`,
		`tugra_http_requests_total{code="200",method="GET",route="GET /ok"} 1`,
		`tugra_http_requests_total{code="404",method="GET",route="unmatched"} 20`,
		`tugra_http_request_duration_seconds_count{route="GET /ok"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(out, "tenant-1") || strings.Contains(out, "/nothing") {
		t.Error("a requested path became a label")
	}
}

func TestEventsAndPool(t *testing.T) {
	pool, err := db.Open(context.Background(), dbtest.New(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	m := metrics.New(pool)
	m.Event("user.sign_in", "failure")
	m.Event("user.sign_in", "failure")
	out := scrape(t, m)
	for _, want := range []string{`tugra_audit_events_total{action="user.sign_in",outcome="failure"} 2`, `tugra_db_connections{state="max"}`, "tugra_db_acquires_total"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
}

func TestAStatusIsTheFirstOneWritten(t *testing.T) {
	m := metrics.New(nil)
	h := m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusInternalServerError) // ignored by net/http as well
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/x", nil))
	if out := scrape(t, m); !strings.Contains(out, `code="201"`) || strings.Contains(out, `code="500"`) {
		t.Error(out)
	}
}

func TestPendingReencryption(t *testing.T) {
	m := metrics.New(nil)
	var fail bool
	m.ReportPendingReencryption(func(context.Context) (int64, error) {
		if fail {
			return 0, errors.New("the database is gone")
		}
		return 3, nil
	})
	if out := scrape(t, m); !strings.Contains(out, "tugra_encryption_values_pending 3") {
		t.Error(out)
	}
	// Without the number the rest is still served, and no false zero.
	fail = true
	if out := scrape(t, m); strings.Contains(out, "tugra_encryption_values_pending") || !strings.Contains(out, "go_goroutines") {
		t.Error(out)
	}
}

func TestEmailsAreCounted(t *testing.T) {
	m := metrics.New(nil)
	m.Email("sent", 1)
	m.Email("expired", 3)
	out := scrape(t, m)
	for _, want := range []string{`tugra_emails_total{outcome="sent"} 1`, `tugra_emails_total{outcome="expired"} 3`} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
}

// A client chooses the method, so only the known ones become a label.
func TestUnknownMethodsShareOneSeries(t *testing.T) {
	m := metrics.New(nil)
	h := m.Middleware(http.NotFoundHandler())
	for i := range 20 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(fmt.Sprintf("MADEUP%d", i), "/x", nil))
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("DELETE", "/x", nil))
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_http_requests_total{code="404",method="other",route="unmatched"} 20`,
		`tugra_http_requests_total{code="404",method="DELETE",route="unmatched"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(out, "MADEUP") {
		t.Error("a requested method became a label")
	}
}

func TestIDPRequestsAreTimedWithFixedLabels(t *testing.T) {
	m := metrics.New(nil)
	m.IDPRequest("google", "token", 120*time.Millisecond)
	m.IDPRequest("apple", "jwks", time.Second)
	m.IDPRequest("evil\nprovider", "../x", time.Second) // never becomes a label
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_idp_request_duration_seconds_count{endpoint="token",provider="google"} 1`,
		`tugra_idp_request_duration_seconds_count{endpoint="jwks",provider="apple"} 1`,
		`tugra_idp_request_duration_seconds_count{endpoint="other",provider="other"} 1`,
		`tugra_idp_request_duration_seconds_bucket{endpoint="token",provider="google",le="0.25"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(out, "evil") {
		t.Error("a caller value became a label")
	}
}

func TestSocialNativeSignInsHaveFixedLabels(t *testing.T) {
	m := metrics.New(nil)
	m.SocialNativeSignIn("google", "success")
	m.SocialNativeSignIn("apple", "token_replayed")
	m.SocialNativeSignIn("evil", "invented")
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_social_native_sign_ins_total{provider="google",result="success"} 1`,
		`tugra_social_native_sign_ins_total{provider="apple",result="token_replayed"} 1`,
		`tugra_social_native_sign_ins_total{provider="other",result="other"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
}

func TestEgressRequestsHaveFixedLabels(t *testing.T) {
	m := metrics.New(nil)
	m.EgressRequest("logout", "")
	m.EgressRequest("logout", egress.BlockedAddress)
	for i := range 20 { // names and classes that a caller invents are one series
		m.EgressRequest(fmt.Sprintf("tenant-%d", i), egress.Class(fmt.Sprintf("c%d", i)))
	}
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_outbound_requests_total{class="ok",purpose="logout"} 1`,
		`tugra_outbound_requests_total{class="blocked_address",purpose="logout"} 1`,
		`tugra_outbound_requests_total{class="other",purpose="other"} 20`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestBackchannelLogoutMetrics(t *testing.T) {
	m := metrics.New(nil)
	m.Backchannel("sent", 2)
	m.Backchannel("failed", 1)
	m.Backchannel("evil-"+"outcome", 5) // an outcome that a caller invents is one series
	if out := scrape(t, m); strings.Contains(out, "tugra_backchannel_logout_queue_depth") {
		t.Error("the depth is reported before it is wired")
	}
	m.ReportBackchannelQueue(func(context.Context) (int64, error) { return 7, nil })
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_backchannel_logouts_total{outcome="sent"} 2`,
		`tugra_backchannel_logouts_total{outcome="failed"} 1`,
		`tugra_backchannel_logouts_total{outcome="other"} 5`,
		`tugra_backchannel_logout_queue_depth 7`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "evil") {
		t.Error("a caller value became a label")
	}
	// Without the database there is no number.
	down := metrics.New(nil)
	down.ReportBackchannelQueue(func(context.Context) (int64, error) { return 0, errors.New("down") })
	if strings.Contains(scrape(t, down), "tugra_backchannel_logout_queue_depth") {
		t.Error("a zero is reported while the database does not answer")
	}
}

func TestGenericProvidersUseTheOIDCLabel(t *testing.T) {
	m := metrics.New(nil)
	m.SocialSignIn("oidc", "success")
	m.SocialSignIn("oidc", "account_exists")
	m.SocialSignIn("oidc", "issuer_changed")
	m.IDPRequest("oidc", "token", time.Second)
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_social_sign_ins_total{provider="oidc",result="success"} 1`,
		`tugra_social_sign_ins_total{provider="oidc",result="account_exists"} 1`,
		`tugra_social_sign_ins_total{provider="oidc",result="issuer_changed"} 1`,
		`tugra_idp_request_duration_seconds_count{endpoint="token",provider="oidc"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	m.SocialSignIn("entra", "success") // a slug is not a label
	if out = scrape(t, m); strings.Contains(out, "entra") {
		t.Error("a slug became a label")
	}
}

func TestUnusualSignInsHaveFixedLabels(t *testing.T) {
	m := metrics.New(nil)
	m.UnusualSignIn("notify")
	m.UnusualSignIn("step_up")
	m.UnusualSignIn("whatever a caller sends")
	out := scrape(t, m)
	for _, want := range []string{
		`tugra_unusual_sign_ins_total{action="notify"} 1`,
		`tugra_unusual_sign_ins_total{action="step_up"} 1`,
		`tugra_unusual_sign_ins_total{action="other"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
}
