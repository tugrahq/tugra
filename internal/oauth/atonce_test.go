package oauth_test

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/tugrahq/tugra/internal/ratelimit"
)

// statuses sends the form n times at the same moment from one address and counts
// the answers by status.
func (f *authFixture) statuses(t *testing.T, n int, clientID, secret string, form url.Values) map[int]int {
	t.Helper()
	got := map[int]int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range n {
		req, err := http.NewRequest(http.MethodPost, f.url+"/t/acme/oauth/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", "203.0.113.50")
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
		wg.Go(func() {
			<-start
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_ = res.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			got[res.StatusCode]++
		})
	}
	close(start)
	wg.Wait()
	return got
}

// A busy client with the right secret is never refused, however many of its
// requests run at once from one address.
func TestRightSecretsAtOnceAreNotRateLimited(t *testing.T) {
	f := newAuthFixture(t)
	n := 4 * ratelimit.TokenClient.Source.Max
	got := f.statuses(t, n, "worker", f.secrets["acme/worker"], url.Values{"grant_type": {"client_credentials"}})
	if got[http.StatusOK] != n {
		t.Errorf("answers: %v", got)
	}
}

// Wrong secrets stop at the limit, also when they all arrive at once.
func TestWrongSecretsAtOnceStopAtTheLimit(t *testing.T) {
	f := newAuthFixture(t)
	limit := ratelimit.TokenClient.Source.Max
	got := f.statuses(t, 4*limit, "web", "wrong-secret", url.Values{"grant_type": {"client_credentials"}})
	if got[http.StatusUnauthorized] != limit || got[http.StatusTooManyRequests] != 3*limit {
		t.Errorf("answers: %v", got)
	}
}

// The same for codes that do not work.
func TestWrongCodesAtOnceStopAtTheLimit(t *testing.T) {
	f := newAuthFixture(t)
	limit := ratelimit.TokenCode.Source.Max
	got := f.statuses(t, 4*limit, "web", f.secrets["acme/web"], codeForm("garbage"))
	if got[http.StatusBadRequest] != limit || got[http.StatusTooManyRequests] != 3*limit {
		t.Errorf("answers: %v", got)
	}
}
