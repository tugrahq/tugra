package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// op is one request (or a short chain of them) of a scenario.
type op func(ctx context.Context) error

// scenario builds the op of one worker. Setup work, such as signing in, is
// done in build and is not measured.
type scenario struct {
	name  string
	about string
	build func(ctx context.Context, e env, worker, users int) (op, error)
}

var scenarios = []scenario{
	{"signin", "password sign-in, direct API (argon2id)", func(_ context.Context, e env, w, users int) (op, error) {
		c := newHTTP(1, false)
		var n atomic.Uint64
		return func(ctx context.Context) error {
			i := int(n.Add(1)) + w*7919
			_, err := e.signIn(ctx, c, userLogin(i%users), fmt.Sprintf("10.%d.%d.%d", w%250, (i/250)%250, i%250+1))
			return err
		}, nil
	}},
	{"client_credentials", "token endpoint, client credentials grant", func(_ context.Context, e env, _, _ int) (op, error) {
		c := newHTTP(1, false)
		return func(ctx context.Context) error { _, err := e.clientCredentials(ctx, c); return err }, nil
	}},
	{"code", "authorize with a session cookie, then code exchange", func(ctx context.Context, e env, w, users int) (op, error) {
		c, _, err := e.openSession(ctx, userLogin(w%users))
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			code, err := e.authorize(ctx, c, "")
			if err != nil {
				return err
			}
			_, err = e.exchange(ctx, c, code)
			return err
		}, nil
	}},
	{"refresh", "refresh token grant (rotates the token)", func(ctx context.Context, e env, w, users int) (op, error) {
		c := newHTTP(1, false)
		t, err := e.signIn(ctx, c, userLogin(w%users), "10.250.0.1")
		if err != nil {
			return nil, err
		}
		if t.Refresh == "" {
			return nil, fmt.Errorf("sign-in gave no refresh token")
		}
		refresh := t.Refresh
		return func(ctx context.Context) error {
			t, err := e.refresh(ctx, c, refresh)
			if err == nil {
				refresh = t.Refresh
			}
			return err
		}, nil
	}},
	{"userinfo", "UserInfo with an access token", func(ctx context.Context, e env, w, users int) (op, error) {
		c, t, err := e.openSession(ctx, userLogin(w%users))
		if err != nil {
			return nil, err
		}
		return func(ctx context.Context) error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.issuer()+"/userinfo", nil)
			req.Header.Set("Authorization", "Bearer "+t.Access)
			return expect(do(c, req))
		}, nil
	}},
	{"management", "management API reads: a page of users, then one user", func(ctx context.Context, e env, _, _ int) (op, error) {
		return e.managementReads(ctx, newHTTP(1, false))
	}},
	{"jwks", "public keys of the tenant (what a verifying application fetches)", func(_ context.Context, e env, _, _ int) (op, error) {
		c := newHTTP(1, false)
		return func(ctx context.Context) error {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.issuer()+"/.well-known/jwks.json", nil)
			return expect(do(c, req))
		}, nil
	}},
}

func expect(status int, body []byte, err error) error {
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("status %d: %.120s", status, body)
	}
	return nil
}

// result is the outcome of one scenario at one concurrency.
type result struct {
	name        string
	concurrency int
	ok, failed  int
	elapsed     time.Duration
	lat         []time.Duration
	firstErr    error
}

func (r result) rps() float64 { return float64(r.ok) / r.elapsed.Seconds() }

func (r result) quantile(q float64) time.Duration {
	if len(r.lat) == 0 {
		return 0
	}
	return r.lat[min(len(r.lat)-1, int(q*float64(len(r.lat))))]
}

// load runs the scenario with c workers: a warm-up, then the measured time.
// hook is called at the start and at the end of the measured time.
func load(ctx context.Context, e env, s scenario, c, users int, warmup, d time.Duration, hook func(event string, requests int)) (result, error) {
	ops := make([]op, c)
	var wg sync.WaitGroup
	var setupErr error
	var mu sync.Mutex
	sem := make(chan struct{}, 8) // sign-ins of the setup run in small groups
	for i := range c {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			o, err := s.build(ctx, e, i, users)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && setupErr == nil {
				setupErr = err
			}
			ops[i] = o
		}()
	}
	wg.Wait()
	if setupErr != nil {
		return result{}, setupErr
	}

	start := time.Now()
	measureFrom := start.Add(warmup)
	end := measureFrom.Add(d)
	res := make([]result, c)
	started := make(chan struct{})
	go func() {
		defer close(started)
		time.Sleep(time.Until(measureFrom))
		hook("start", 0)
	}()
	for i := range c {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &res[i]
			for {
				t0 := time.Now()
				if t0.After(end) {
					return
				}
				err := ops[i](ctx)
				took := time.Since(t0)
				if t0.Before(measureFrom) {
					continue
				}
				if err != nil {
					r.failed++
					if r.firstErr == nil {
						r.firstErr = err
					}
					continue
				}
				r.ok++
				r.lat = append(r.lat, took)
			}
		}()
	}
	wg.Wait()
	<-started
	out := result{name: s.name, concurrency: c, elapsed: d}
	for _, r := range res {
		out.ok += r.ok
		out.failed += r.failed
		out.lat = append(out.lat, r.lat...)
		if out.firstErr == nil {
			out.firstErr = r.firstErr
		}
	}
	slices.Sort(out.lat)
	hook("end", out.ok)
	return out, nil
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d)/float64(time.Millisecond)) }

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	dur := fs.Duration("duration", 10*time.Second, "measured time of each run")
	warm := fs.Duration("warmup", 2*time.Second, "warm-up before the measured time")
	conc := fs.String("c", "1,32", "numbers of concurrent workers, one run each")
	users := fs.Int("users", 256, "users made by setup")
	only := fs.String("only", "", "comma-separated scenarios; all if empty")
	hookCmd := fs.String("hook", "", "program run with `start|end scenario workers requests` around the measured time of each run")
	jsonOut := fs.String("json", "", "also write the numbers to this file, for `bench compare`")
	_ = fs.Parse(args)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	var levels []int
	for _, f := range strings.Split(*conc, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 {
			return fmt.Errorf("bad -c value %q", f)
		}
		levels = append(levels, n)
	}
	fmt.Println("| Scenario | Workers | Requests/s | p50 ms | p95 ms | p99 ms | Failed |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|")
	ctx := context.Background()
	failed := false
	var saved []measurement
	for _, s := range scenarios {
		if *only != "" && !slices.Contains(strings.Split(*only, ","), s.name) {
			continue
		}
		for _, c := range levels {
			r, err := load(ctx, e, s, c, *users, *warm, *dur, runHook(ctx, *hookCmd, s.name, c))
			if err != nil {
				return fmt.Errorf("%s: %w", s.name, err)
			}
			fmt.Printf("| %s | %d | %.0f | %s | %s | %s | %d |\n", s.name, c, r.rps(), ms(r.quantile(0.5)), ms(r.quantile(0.95)), ms(r.quantile(0.99)), r.failed)
			saved = append(saved, measurement{
				Scenario: s.name, Workers: c, Requests: r.ok, Failed: r.failed, PerSecond: r.rps(),
				P50: float64(r.quantile(0.5)) / float64(time.Millisecond), P95: float64(r.quantile(0.95)) / float64(time.Millisecond), P99: float64(r.quantile(0.99)) / float64(time.Millisecond),
			})
			if r.failed > 0 {
				failed = true
				fmt.Fprintf(os.Stderr, "%s with %d workers: %d failed, first: %v\n", s.name, c, r.failed, r.firstErr)
			}
		}
	}
	if *jsonOut != "" {
		if err := writeMeasurements(*jsonOut, saved); err != nil {
			return err
		}
	}
	if failed {
		return fmt.Errorf("some requests failed, the numbers above are not valid")
	}
	return nil
}

// runHook runs the program of -hook. Its output goes to stderr, so that the
// table on stdout stays clean. A failure is reported and does not stop the run.
func runHook(ctx context.Context, program, scenario string, workers int) func(string, int) {
	return func(event string, requests int) {
		if program == "" {
			return
		}
		cmd := exec.CommandContext(ctx, program, event, scenario, strconv.Itoa(workers), strconv.Itoa(requests))
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "hook %s %s: %v\n", event, scenario, err)
		}
	}
}

// setup creates the users and checks that the clients work.
func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	users := fs.Int("users", 256, "number of users")
	_ = fs.Parse(args)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	ctx := context.Background()
	c := newHTTP(8, false)
	st, body, err := postForm(ctx, c, e.base+"/system/oauth/token", "provisioner", e.provisioner,
		url.Values{"grant_type": {"client_credentials"}, "audience": {"tugra"}})
	t, err := parseTokens(st, body, err)
	if err != nil {
		return fmt.Errorf("management token: %w", err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	var next atomic.Int64
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= *users {
					return
				}
				req := map[string]string{"email": userLogin(i), "name": fmt.Sprintf("User %d", i), "password": e.password}
				b, _ := jsonBytes(req)
				r, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.base+"/api/v1/tenants/"+tenant+"/users", b)
				r.Header.Set("Authorization", "Bearer "+t.Access)
				r.Header.Set("Content-Type", "application/json")
				status, out, err := do(c, r)
				if err == nil && status != http.StatusCreated && status != http.StatusConflict {
					err = fmt.Errorf("status %d: %.120s", status, out)
				}
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	// The three client paths of the scenarios, once each.
	if _, err := e.signIn(ctx, c, userLogin(0), "10.250.0.9"); err != nil {
		return fmt.Errorf("direct sign-in: %w", err)
	}
	if _, _, err := e.openSession(ctx, userLogin(0)); err != nil {
		return fmt.Errorf("code flow: %w", err)
	}
	fmt.Printf("%d users ready\n", *users)
	return nil
}
