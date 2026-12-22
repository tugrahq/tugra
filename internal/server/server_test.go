package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/secheaders"
)

func TestHealthz(t *testing.T) {
	w := httptest.NewRecorder()
	Handler(Options{}, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK || w.Body.String() != `{"status":"ok"}` {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
}

// Every answer says that its type is not to be guessed, the JSON documents of
// the issuers included (found by the ZAP scan of #224).
func TestNoSniffOnEveryAnswer(t *testing.T) {
	h := Handler(Options{Ready: func(context.Context) error { return nil }}, slog.New(slog.DiscardHandler))
	for _, path := range []string{"/healthz", "/readyz", "/nothing"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s (%d): X-Content-Type-Options = %q", path, w.Code, got)
		}
	}
}

// Every answer turns the browser features off and keeps itself from loads of
// other origins without CORS (#263). The answers that applications read with
// CORS are tested with their endpoints.
func TestPermissionsAndResourcePolicyOnEveryAnswer(t *testing.T) {
	h := Handler(Options{Ready: func(context.Context) error { return nil }}, slog.New(slog.DiscardHandler))
	for _, path := range []string{"/healthz", "/readyz", "/nothing"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("Permissions-Policy"); got != secheaders.PermissionsPolicy {
			t.Errorf("%s (%d): Permissions-Policy = %q", path, w.Code, got)
		}
		if got := w.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
			t.Errorf("%s (%d): Cross-Origin-Resource-Policy = %q", path, w.Code, got)
		}
	}
}

func TestPanelRoute(t *testing.T) {
	panel := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "panel "+r.URL.Path) })
	w := httptest.NewRecorder()
	Handler(Options{Panel: panel}, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	if w.Code != http.StatusOK || w.Body.String() != "panel /admin/users" {
		t.Errorf("got %d %q", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	Handler(Options{Panel: panel}, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin", nil))
	if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != "/admin/" {
		t.Errorf("/admin: %d %q", w.Code, w.Header().Get("Location"))
	}
	// The other routes keep working next to it, and without a panel the path is gone.
	w = httptest.NewRecorder()
	Handler(Options{Panel: panel}, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Errorf("/healthz: %d", w.Code)
	}
	w = httptest.NewRecorder()
	Handler(Options{}, nil).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("without a panel: %d, want 404", w.Code)
	}
}

func TestReadyz(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code int
		body string
	}{
		"ready":       {nil, http.StatusOK, `{"status":"ok"}`},
		"unreachable": {errors.New("dial tcp 10.0.0.5:5432: refused"), http.StatusServiceUnavailable, `{"status":"unavailable"}`},
	} {
		t.Run(name, func(t *testing.T) {
			ready := func(context.Context) error { return c.err }
			w := httptest.NewRecorder()
			Handler(Options{Ready: ready}, slog.New(slog.DiscardHandler)).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if w.Code != c.code || w.Body.String() != c.body {
				t.Fatalf("got %d %q", w.Code, w.Body.String())
			}
		})
	}
}

func TestServeFinishesRunningRequestsOnShutdown(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "done")
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- Serve(ctx, l, handler, slog.New(slog.DiscardHandler)) }()

	body := make(chan string, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		res, err := client.Get("http://" + l.Addr().String())
		if err != nil {
			body <- err.Error()
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		body <- string(b)
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request never reached the handler")
	}
	cancel()
	select {
	case err := <-served:
		t.Fatalf("Serve returned before the request finished: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if got := <-body; got != "done" {
		t.Errorf("body = %q", got)
	}
	if err := <-served; err != nil {
		t.Errorf("Serve = %v", err)
	}
}

func TestServeReportsListenerFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if err := Serve(context.Background(), l, http.NotFoundHandler(), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("want an error")
	}
}

// A request that waits for a database that does not answer ends: its context
// has a deadline, which the database driver honours.
func TestEveryRequestHasADeadline(t *testing.T) {
	var deadline time.Time
	var ok bool
	panel := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { deadline, ok = r.Context().Deadline() })
	before := time.Now()
	Handler(Options{Panel: panel}, nil).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/admin/", nil))
	if !ok {
		t.Fatal("the request has no deadline")
	}
	if left := deadline.Sub(before); left > requestTimeout+time.Second || left < requestTimeout-time.Second {
		t.Errorf("the deadline is %s away, want %s", left, requestTimeout)
	}
}
