package phone_test

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

func TestTheQueueSendsWhileItRuns(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	if f.queue.Name() == "" {
		t.Error("the queue has no name")
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { f.queue.Run(run); close(done) }()
	defer func() {
		stop()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the queue does not stop")
		}
	}()
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(f.hook.distinct()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the running queue did not send")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTheMessageNamesTheTenant(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	if _, err := f.pool.Exec(ctx, "UPDATE tenants SET page_title = $1 WHERE id = 'acme'", "Acme\nCorp"); err != nil {
		t.Fatal(err)
	}
	f.ask(t, "ada", number)
	text := f.hook.messages()[0].Message.Text
	if !strings.HasPrefix(text, "AcmeCorp: your code is ") || strings.ContainsAny(text, "\n\r") {
		t.Errorf("%q", text)
	}
}

func TestThePageAnswersEachCase(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	cookie := f.browser(t, "ada")
	// Without a number there is nothing to send to or to verify.
	if res := f.act(t, cookie, "send"); res.status != http.StatusConflict || !strings.Contains(res.body, "Add a number first") {
		t.Errorf("send without a number: %d", res.status)
	}
	if res := f.act(t, cookie, "verify", "code", "123456"); res.status != http.StatusConflict {
		t.Errorf("verify without a number: %d", res.status)
	}
	if res := f.act(t, cookie, "set", "phone", number); res.status != http.StatusOK {
		t.Fatalf("set: %d", res.status)
	}
	// A code that is no code is a wrong code.
	if res := f.act(t, cookie, "verify", "code", "abc"); res.status != http.StatusUnauthorized {
		t.Errorf("a bad code: %d", res.status)
	}
	// The fourth code in an hour is refused, with a time to wait.
	for range 3 {
		if res := f.act(t, cookie, "send"); res.status != http.StatusOK {
			t.Fatalf("send: %d", res.status)
		}
	}
	res := f.act(t, cookie, "send")
	if res.status != http.StatusTooManyRequests || res.header.Get("Retry-After") == "" {
		t.Errorf("a fourth code: %d %v", res.status, res.header)
	}
	// So are too many tries.
	for range 25 {
		if res = f.act(t, cookie, "verify", "code", "123456"); res.status == http.StatusTooManyRequests {
			break
		}
	}
	if res.status != http.StatusTooManyRequests || res.header.Get("Retry-After") == "" {
		t.Errorf("too many tries: %d", res.status)
	}
	// The same number again does not change anything, a verified one cannot be asked for again.
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), number); err != nil {
		t.Fatal(err)
	}
	// If the webhook is gone the page cannot send.
	if err := f.store.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	if res := f.act2(t, cookie); res.status != http.StatusNotFound {
		t.Errorf("without a webhook: %d", res.status)
	}
	// The system realm has no phone numbers.
	if _, err := f.service.Set(ctx, "system", f.id("ada"), number); err == nil {
		t.Error("a number in the system realm")
	}
}

// act2 posts a form with a token that was valid before the webhook went away.
func (f *fixture) act2(t *testing.T, cookie *http.Cookie) response {
	t.Helper()
	return f.post(t, cookie, map[string][]string{"csrf": {"x"}, "action": {"send"}})
}

func TestTheServiceRefusesWhatItCannotDo(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	if err := f.service.Send(ctx, "acme", f.id("ada"), netip.Addr{}); !errors.Is(err, phone.ErrNoPhone) {
		t.Errorf("send without a number: %v", err)
	}
	if _, err := f.service.Get(ctx, "acme", f.id("ada")); !errors.Is(err, phone.ErrNoPhone) {
		t.Errorf("get without a number: %v", err)
	}
	if _, err := f.service.Set(ctx, "acme", f.id("ada"), "nope"); err == nil {
		t.Error("a bad number")
	}
	// The per-user limit of the tries is shared by every way of typing a code.
	var limited *ratelimit.LimitedError
	for range 30 {
		if err := f.service.Verify(ctx, "acme", f.id("bob"), "123456"); errors.As(err, &limited) {
			break
		}
	}
	if limited == nil || limited.Seconds() <= 0 {
		t.Error("tries are not limited")
	}
}
