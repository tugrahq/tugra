// Package resilience holds the failure tests of Tugra: what the real binary does
// when PostgreSQL stops or stalls, when a mail server hangs, when the process
// is killed in the middle of a request, when two instances are restarted one
// after the other, and when too many sign-ins arrive at once.
//
// The tests need a running Toxiproxy and PostgreSQL, and a built binary, so
// they skip unless TUGRA_TOXIPROXY_URL is set. scripts/resilience/run.sh starts
// both in containers and runs them; see docs/resilience.md.
package resilience

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
)

const (
	tenant   = "acme"
	issuer   = "https://id.example.com" // what the instances say they are; requests go to their ports
	callback = "https://app.example.com/cb"
	verifier = "a-verifier-of-at-least-43-characters-0123456789"
	password = "correct horse battery"
)

// binary is the Tugra under test.
var binary string

func TestMain(m *testing.M) {
	if os.Getenv("TUGRA_TOXIPROXY_URL") == "" {
		os.Exit(m.Run()) // every test skips
	}
	dir, err := os.MkdirTemp("", "tugra-resilience")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = os.Getenv("TUGRA_BIN")
	if binary == "" {
		binary = filepath.Join(dir, "tugra")
		build := exec.Command("go", "build", "-o", binary, "github.com/tugrahq/tugra/cmd/tugra")
		build.Stderr = os.Stderr
		if err := build.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "build:", err)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// lab is what a test runs in: a database of its own, Toxiproxy, a pool on the
// database that does not go through a proxy, and the secrets of the run.
type lab struct {
	t        *testing.T
	toxi     toxiproxy
	database string // URL of the database, direct
	pool     *pgxpool.Pool
	secret   map[string]string
	// smtp is the server block of the configuration file, empty for none.
	smtp string
	// env is added to the environment of every instance.
	env []string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	api := os.Getenv("TUGRA_TOXIPROXY_URL")
	if api == "" {
		t.Skip("TUGRA_TOXIPROXY_URL is not set: run scripts/resilience/run.sh")
	}
	l := &lab{t: t, toxi: toxiproxy{api: strings.TrimRight(api, "/")}, secret: map[string]string{
		"BACKEND_SECRET": rand.Text() + rand.Text(), "WEB_SECRET": rand.Text() + rand.Text(),
	}}
	l.database = dbtest.New(t)
	pool, err := pgxpool.New(context.Background(), l.database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	l.pool = pool
	return l
}

// config is the configuration file of every instance: one tenant with a
// client of the direct API and a client of the code flow.
func (l *lab) config() string {
	return `version: 1
revision: 1
tenants:
  - id: acme
    name: Acme
    clients:
      - id: backend
        secret: ${BACKEND_SECRET}
        grants: [direct_sign_in, refresh_token, client_credentials]
      - id: web
        secret: ${WEB_SECRET}
        grants: [authorization_code, refresh_token]
        redirect_uris: [` + callback + `]
        scopes: [openid, offline_access]
` + l.smtp
}

// user makes a user in the database, which has to be migrated, and returns the
// login.
func (l *lab) user(i int) (directory.User, string) {
	l.t.Helper()
	email := fmt.Sprintf("user%03d@acme.test", i)
	u, err := directory.CreateUser(context.Background(), l.pool, tenant, directory.NewUser{
		Profile: directory.Profile{Email: email}, Password: password,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return u, email
}

// toxiproxy talks to the API of Toxiproxy.
type toxiproxy struct{ api string }

type proxy struct {
	x      toxiproxy
	name   string
	listen string
	t      *testing.T
}

func (x toxiproxy) do(t *testing.T, method, path string, in any) []byte {
	t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, x.api+path, body)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("toxiproxy %s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	out, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		t.Fatalf("toxiproxy %s %s: %d %s", method, path, res.StatusCode, out)
	}
	return out
}

// proxy starts a proxy on a free port of the loopback address to upstream.
func (x toxiproxy) proxy(t *testing.T, name, upstream string) *proxy {
	t.Helper()
	name = name + "-" + strings.ToLower(rand.Text()[:6])
	out := x.do(t, http.MethodPost, "/proxies", map[string]any{
		"name": name, "listen": "127.0.0.1:0", "upstream": upstream, "enabled": true,
	})
	var got struct{ Listen string }
	if err := json.Unmarshal(out, &got); err != nil || got.Listen == "" {
		t.Fatalf("toxiproxy answered %s", out)
	}
	t.Cleanup(func() {
		req, _ := http.NewRequest(http.MethodDelete, x.api+"/proxies/"+name, nil)
		if res, err := http.DefaultClient.Do(req); err == nil {
			_ = res.Body.Close()
		}
	})
	return &proxy{x: x, name: name, listen: got.Listen, t: t}
}

// addr is the host:port to connect to.
func (p *proxy) addr() string { return p.listen }

// down closes the connections and refuses new ones, as a server that stopped.
func (p *proxy) down() {
	p.t.Helper()
	p.x.do(p.t, http.MethodPost, "/proxies/"+p.name, map[string]any{"enabled": false})
}

func (p *proxy) up() {
	p.t.Helper()
	p.x.do(p.t, http.MethodPost, "/proxies/"+p.name, map[string]any{"enabled": true})
}

// toxic adds a toxic to both directions.
func (p *proxy) toxic(kind string, attributes map[string]any) {
	p.t.Helper()
	for _, stream := range []string{"upstream", "downstream"} {
		p.x.do(p.t, http.MethodPost, "/proxies/"+p.name+"/toxics", map[string]any{
			"name": kind + "_" + stream, "type": kind, "stream": stream, "toxicity": 1.0, "attributes": attributes,
		})
	}
}

// heal removes every toxic.
func (p *proxy) heal() {
	p.t.Helper()
	for _, kind := range []string{"latency", "timeout", "reset_peer", "bandwidth", "slow_close", "limit_data"} {
		for _, stream := range []string{"upstream", "downstream"} {
			req, _ := http.NewRequest(http.MethodDelete, p.x.api+"/proxies/"+p.name+"/toxics/"+kind+"_"+stream, nil)
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
			}
		}
	}
}

// through returns the URL of the database with the host of the proxy.
func through(t *testing.T, database string, p *proxy) string {
	t.Helper()
	u, err := url.Parse(database)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = p.addr()
	return u.String()
}

// upstream is the host:port of the database server, for a proxy.
func upstream(t *testing.T, database string) string {
	t.Helper()
	u, err := url.Parse(database)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// instance is one Tugra process.
type instance struct {
	t    *testing.T
	lab  *lab
	port int
	base string
	env  []string
	file string

	mu   sync.Mutex
	cmd  *exec.Cmd
	done chan struct{}
	log  bytes.Buffer
	exit error
}

// instance prepares an instance on a free port. databaseURL is what the
// instance connects to (direct, or through a proxy). start runs it.
func (l *lab) instance(databaseURL string, extra ...string) *instance {
	l.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	file := filepath.Join(l.t.TempDir(), fmt.Sprintf("tugra-%d.yaml", port))
	if err := os.WriteFile(file, []byte(l.config()), 0o600); err != nil {
		l.t.Fatal(err)
	}
	i := &instance{t: l.t, lab: l, port: port, base: fmt.Sprintf("http://127.0.0.1:%d", port), file: file}
	i.env = append([]string{
		"TUGRA_DATABASE_URL=" + databaseURL,
		"TUGRA_PUBLIC_URL=" + issuer,
		"TUGRA_LISTEN_ADDR=" + fmt.Sprintf("127.0.0.1:%d", port),
		"TUGRA_ENCRYPTION_KEY=" + testKey(),
		"TUGRA_TRUSTED_PROXIES=127.0.0.1/32",
		"TUGRA_CONFIG=" + file,
		"BACKEND_SECRET=" + l.secret["BACKEND_SECRET"],
		"WEB_SECRET=" + l.secret["WEB_SECRET"],
		"PATH=" + os.Getenv("PATH"),
	}, append(l.env, extra...)...)
	l.t.Cleanup(func() {
		i.terminate()
		i.assertNoCrash()
	})
	return i
}

// start runs the process and waits until /readyz answers.
func (i *instance) start() {
	i.t.Helper()
	i.startProcess()
	i.waitReady(30 * time.Second)
}

func (i *instance) startProcess() {
	i.t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	cmd := exec.Command(binary)
	cmd.Env = i.env
	w := &syncWriter{mu: &i.mu, b: &i.log}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		i.t.Fatal(err)
	}
	done := make(chan struct{})
	i.cmd, i.done = cmd, done
	go func() {
		i.exit = cmd.Wait()
		close(done)
	}()
}

type syncWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	return len(p), nil
}

func (i *instance) waitReady(d time.Duration) {
	i.t.Helper()
	deadline := time.Now().Add(d)
	for {
		select {
		case <-i.done:
			i.t.Fatalf("tugra stopped before it was ready: %v\n%s", i.exit, i.logs())
		default:
		}
		if status, _ := i.get("/readyz", time.Second); status == http.StatusOK {
			return
		}
		if time.Now().After(deadline) {
			i.t.Fatalf("tugra was not ready in %s\n%s", d, i.logs())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// kill ends the process with SIGKILL and waits for it.
func (i *instance) kill() {
	i.t.Helper()
	i.mu.Lock()
	cmd, done := i.cmd, i.done
	i.mu.Unlock()
	if cmd == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGKILL)
	<-done
}

// terminate stops the process as a deployment does (SIGTERM) and waits for it,
// then kills it if it does not end.
func (i *instance) terminate() {
	i.mu.Lock()
	cmd, done := i.cmd, i.done
	i.mu.Unlock()
	if cmd == nil {
		return
	}
	select {
	case <-done:
		return
	default:
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		i.t.Errorf("tugra did not stop in 30 s after SIGTERM")
	}
}

func (i *instance) running() bool {
	select {
	case <-i.done:
		return false
	default:
		return i.cmd != nil
	}
}

func (i *instance) pid() int { return i.cmd.Process.Pid }

func (i *instance) logs() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.log.String()
}

// assertNoCrash fails the test if the process wrote a panic or a fatal error.
func (i *instance) assertNoCrash() {
	for _, bad := range []string{"panic:", "fatal error:", "goroutine 1 [", "DATA RACE"} {
		if strings.Contains(i.logs(), bad) {
			i.t.Errorf("tugra crashed (%q in its output):\n%s", bad, i.logs())
			return
		}
	}
}

func (i *instance) get(path string, timeout time.Duration) (int, []byte) {
	client := &http.Client{Timeout: timeout}
	res, err := client.Get(i.base + path)
	if err != nil {
		return 0, nil
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// answer is the outcome of one request.
type answer struct {
	status  int
	body    map[string]any
	raw     []byte
	took    time.Duration
	err     error
	headers http.Header
}

func (a answer) str(field string) string { s, _ := a.body[field].(string); return s }

func (a answer) String() string {
	if a.err != nil {
		return fmt.Sprintf("error after %s: %v", a.took.Round(time.Millisecond), a.err)
	}
	return fmt.Sprintf("%d %.100s after %s", a.status, a.raw, a.took.Round(time.Millisecond))
}

var noRedirect = func(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// One connection per request: a connection that the server killed must
		// not be taken for a failure of the next request.
		Transport: &http.Transport{DisableKeepAlives: true},
	}
}

func send(client *http.Client, req *http.Request) answer {
	start := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return answer{err: err, took: time.Since(start)}
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	a := answer{status: res.StatusCode, raw: raw, headers: res.Header, took: time.Since(start), err: err}
	_ = json.Unmarshal(raw, &a.body)
	return a
}

func (i *instance) clientAuth(name string) string {
	secret := map[string]string{"backend": i.lab.secret["BACKEND_SECRET"], "web": i.lab.secret["WEB_SECRET"]}[name]
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":"+secret))
}

// signIn is the direct API. ip is the address of the end user, for the limits.
func (i *instance) signIn(client *http.Client, login, pw, ip string) answer {
	body, _ := json.Marshal(map[string]string{"login": login, "password": pw, "ip": ip})
	req, _ := http.NewRequest(http.MethodPost, i.base+"/t/"+tenant+"/sign-in", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", i.clientAuth("backend"))
	return send(client, req)
}

func (i *instance) tokenRequest(client *http.Client, clientName string, form url.Values) answer {
	return i.tokenFrom(client, clientName, form, "")
}

// tokenFrom is tokenRequest from the address source, which the limits of the
// endpoint count (Tugra trusts the proxy header of the loopback address).
func (i *instance) tokenFrom(client *http.Client, clientName string, form url.Values, source string) answer {
	req, _ := http.NewRequest(http.MethodPost, i.base+"/t/"+tenant+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", i.clientAuth(clientName))
	if source != "" {
		req.Header.Set("X-Forwarded-For", source)
	}
	return send(client, req)
}

func (i *instance) refresh(client *http.Client, clientName, token string) answer {
	return i.tokenRequest(client, clientName, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
}

func (i *instance) clientCredentials(client *http.Client) answer {
	return i.tokenRequest(client, "backend", url.Values{"grant_type": {"client_credentials"}})
}

func (i *instance) userinfo(client *http.Client, access string) answer {
	req, _ := http.NewRequest(http.MethodGet, i.base+"/t/"+tenant+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+access)
	return send(client, req)
}

func (i *instance) jwks(client *http.Client) answer {
	req, _ := http.NewRequest(http.MethodGet, i.base+"/t/"+tenant+"/.well-known/jwks.json", nil)
	return send(client, req)
}

func (i *instance) passwordReset(client *http.Client, email, ip string) answer {
	body, _ := json.Marshal(map[string]string{"email": email, "ip": ip})
	req, _ := http.NewRequest(http.MethodPost, i.base+"/t/"+tenant+"/password-reset", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", i.clientAuth("backend"))
	return send(client, req)
}

// metric reads one value of /metrics, the first sample of the name.
func (i *instance) metric(name string) (float64, bool) {
	status, body := i.get("/metrics", 5*time.Second)
	if status != http.StatusOK {
		return 0, false
	}
	for line := range strings.SplitSeq(string(body), "\n") {
		if rest, ok := strings.CutPrefix(line, name+" "); ok {
			var v float64
			_, err := fmt.Sscan(rest, &v)
			return v, err == nil
		}
	}
	return 0, false
}

// count runs a query that returns one number on the direct pool.
func (l *lab) count(query string, args ...any) int {
	l.t.Helper()
	var n int
	if err := l.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		l.t.Fatal(err)
	}
	return n
}

// ip returns an address of the end user for the rate limit, one for every n.
func ip(n int) string { return fmt.Sprintf("10.%d.%d.%d", n/65025%250, n/255%255, n%255+1) }

// exec runs a statement on the direct pool.
func (l *lab) exec(query string, args ...any) {
	l.t.Helper()
	if _, err := l.pool.Exec(context.Background(), query, args...); err != nil {
		l.t.Fatal(err)
	}
}

// testKey is an encryption key of 32 different bytes, in base64.
func testKey() string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i*7 + 5)
	}
	return base64.StdEncoding.EncodeToString(k)
}
