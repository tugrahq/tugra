package resilience

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/mail/mailtest"
)

// mailLab starts a mail server behind a proxy, and a Tugra that sends through
// it. The server's certificate is trusted by the process only.
func mailLab(t *testing.T) (*lab, *mailtest.Server, *proxy, *instance) {
	t.Helper()
	l := newLab(t)
	smtp := mailtest.Start(t, mailtest.Options{})
	mailProxy := l.toxi.proxy(t, "smtp", net.JoinHostPort("127.0.0.1", strconv.Itoa(smtp.Port)))
	_, port, _ := net.SplitHostPort(mailProxy.addr())
	l.smtp = "system:\n  smtp:\n    host: 127.0.0.1\n    port: " + port + "\n    security: starttls\n    from: no-reply@acme.test\n"
	cert := filepath.Join(t.TempDir(), "smtp.pem")
	if err := os.WriteFile(cert, smtp.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	l.env = []string{"SSL_CERT_FILE=" + cert}
	i := l.instance(l.database)
	i.start()
	return l, smtp, mailProxy, i
}

// waitFor polls until ok, or fails the test.
func waitFor(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("after %s: %s", d, what)
}

// A mail server that is slow or hangs does not delay sign-in or the token
// endpoint, and a message that could not be sent stays in the queue with a
// time for the next attempt, and is sent when the server is back.
func TestMailServerSlowOrHanging(t *testing.T) {
	l, smtp, mailProxy, i := mailLab(t)
	const users = 12
	logins := make([]string, users)
	for n := range users {
		_, logins[n] = l.user(n)
	}
	c := noRedirect(30 * time.Second)

	// The wiring: a reset request is answered and its message arrives.
	if a := i.passwordReset(c, logins[0], ip(0)); a.status != http.StatusNoContent {
		t.Fatalf("password reset: %v", a)
	}
	waitFor(t, 10*time.Second, "the first message did not arrive", func() bool { return len(smtp.Messages()) == 1 })

	// Slow: every message takes seconds (about 20 round trips), requests are answered at once.
	mailProxy.toxic("latency", map[string]any{"latency": 150})
	start := time.Now()
	for n := 1; n <= 4; n++ {
		if a := i.passwordReset(c, logins[n], ip(n)); a.status != http.StatusNoContent || a.took > time.Second {
			t.Fatalf("password reset with a slow mail server: %v", a)
		}
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("four reset requests took %s with a slow mail server", took)
	}
	waitFor(t, 30*time.Second, "slow messages were not delivered", func() bool { return len(smtp.Messages()) == 5 })
	mailProxy.heal()

	// Hanging: the server accepts connections and never answers.
	mailProxy.toxic("timeout", map[string]any{"timeout": 0})
	for n := 5; n < users; n++ {
		if a := i.passwordReset(c, logins[n], ip(n)); a.status != http.StatusNoContent || a.took > time.Second {
			t.Fatalf("password reset with a mail server that hangs: %v", a)
		}
	}
	// While the workers wait for the server, sign-in and tokens are as fast as
	// ever.
	var mu sync.Mutex
	var slowest time.Duration
	answers := hammer(4, 8*time.Second, func(w, n int) answer {
		var a answer
		if n%2 == 0 {
			a = i.signIn(c, logins[w], password, ip(100+w*1000+n))
		} else {
			a = i.clientCredentials(c)
		}
		mu.Lock()
		slowest = max(slowest, a.took)
		mu.Unlock()
		return a
	})
	for _, a := range answers {
		if a.status != http.StatusOK {
			t.Fatalf("a request failed while the mail server hung: %v", a)
		}
	}
	if slowest > 2*time.Second {
		t.Errorf("a request took %s while the mail server hung (%d requests)", slowest.Round(time.Millisecond), len(answers))
	}
	if smtp.Connections() < 1 {
		t.Error("the mail server was not tried")
	}
	// The messages are not lost and not dropped: they wait for another attempt.
	waitFor(t, 40*time.Second, "failed attempts are not recorded in the queue", func() bool {
		return l.count("SELECT count(*) FROM email_queue WHERE attempts >= 1 AND next_attempt_at > now()") == users-5
	})
	if got := len(smtp.Messages()); got != 5 {
		t.Fatalf("the hanging server got %d messages, want the 5 from before", got)
	}

	// Back: the next attempt is 30 s away, so the test makes it due.
	mailProxy.heal()
	l.exec("UPDATE email_queue SET next_attempt_at = now()")
	waitFor(t, 30*time.Second, "the queued messages were not sent after the server came back", func() bool {
		return len(smtp.Messages()) >= users && l.count("SELECT count(*) FROM email_queue") == 0
	})
	seen := map[string]int{}
	for _, m := range smtp.Messages() {
		seen[m.To]++
	}
	if len(seen) != users {
		t.Errorf("%d recipients got a message, want %d: %v", len(seen), users, seen)
	}
	if !i.running() {
		t.Fatal(fmt.Sprint("the process ended\n", i.logs()))
	}
}
