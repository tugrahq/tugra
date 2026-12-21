// SPDX-License-Identifier: Apache-2.0

package customlogin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/examples/customlogin"
)

// The sign-in against a real Tugra is tested with the endpoints, in
// internal/oauth. These are the answers of the application when it goes wrong.
func TestFailures(t *testing.T) {
	challenge := strings.Repeat("a", 43)
	status, redirectTo := http.StatusOK, ""
	tugra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"client":{"client_id":"grafana"},"redirect_to":"` + redirectTo + `"}`))
	}))
	defer tugra.Close()
	app := customlogin.Handler(customlogin.Config{
		Issuer: tugra.URL + "/t/acme/", ClientID: "backend", ClientSecret: "s",
		Authenticate: func(_ context.Context, login, _ string) (string, bool) { return "id", login == "demo" },
	})
	do := func(method string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/login?"+form.Encode(), nil)
		if method == http.MethodPost {
			r = httptest.NewRequest(method, "/login", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	good := url.Values{"login_challenge": {challenge}, "login": {"demo"}}

	if w := do(http.MethodGet, url.Values{"login_challenge": {challenge}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "grafana") {
		t.Errorf("form: %d %s", w.Code, w.Body)
	}
	if w := do(http.MethodPost, url.Values{"login_challenge": {challenge}, "login": {"other"}}); !strings.Contains(w.Body.String(), "not right") {
		t.Errorf("wrong login: %d %s", w.Code, w.Body)
	}
	for _, bad := range []string{"", "../../system", strings.Repeat("a", 44)} {
		if w := do(http.MethodGet, url.Values{"login_challenge": {bad}}); w.Code != http.StatusBadRequest {
			t.Errorf("challenge %q: %d", bad, w.Code)
		}
	}
	// An address of another host is not followed.
	redirectTo = "https://evil.example.com/x"
	if w := do(http.MethodPost, good); w.Code != http.StatusBadGateway || w.Header().Get("Location") != "" {
		t.Errorf("foreign address: %d %v", w.Code, w.Header())
	}
	redirectTo = tugra.URL + "/t/acme/login/complete?login_verifier=v"
	if w := do(http.MethodPost, good); w.Code != http.StatusSeeOther || w.Header().Get("Location") != redirectTo {
		t.Errorf("accept: %d %v", w.Code, w.Header())
	}
	for code, want := range map[int]int{http.StatusNotFound: http.StatusBadRequest, http.StatusUnauthorized: http.StatusBadGateway} {
		status = code
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if w := do(method, good); w.Code != want {
				t.Errorf("%s when tugra answers %d: %d", method, code, w.Code)
			}
		}
	}
}
