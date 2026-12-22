package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// soakRates is how many requests a second each scenario sends. The load is
// small and constant: the point is time, not pressure.
var soakRates = map[string]float64{
	"signin": 3, "client_credentials": 20, "code": 5, "refresh": 10, "userinfo": 20, "jwks": 20,
}

// sample is what /metrics said at one moment.
type sample struct {
	at                                   time.Duration
	rss, heap                            float64 // bytes
	goroutines, fds, connsUsed, connsMax float64
}

// scrape reads the values that a leak would raise.
func scrape(ctx context.Context, c *http.Client, base string) (sample, error) {
	req, _ := newGet(ctx, base+"/metrics")
	resp, err := c.Do(req)
	if err != nil {
		return sample{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return sample{}, fmt.Errorf("/metrics answered %d", resp.StatusCode)
	}
	var s sample
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		name, value, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		v, err := strconv.ParseFloat(strings.Fields(value)[0], 64)
		if err != nil {
			continue
		}
		switch name {
		case "process_resident_memory_bytes":
			s.rss = v
		case "go_memstats_heap_inuse_bytes":
			s.heap = v
		case "go_goroutines":
			s.goroutines = v
		case "process_open_fds":
			s.fds = v
		case `tugra_db_connections{state="in_use"}`:
			s.connsUsed = v
		case `tugra_db_connections{state="max"}`:
			s.connsMax = v
		}
	}
	return s, sc.Err()
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	s := slices.Clone(values)
	slices.Sort(s)
	return s[len(s)/2]
}

// window is the median of one value over the samples of a part of the run.
func window(samples []sample, get func(sample) float64) float64 {
	v := make([]float64, len(samples))
	for i, s := range samples {
		v[i] = get(s)
	}
	return median(v)
}

// soak sends a constant small load of every scenario for a long time, reads
// /metrics at intervals, and fails when memory, goroutines or file descriptors
// at the end of the run are well above those of the start, or a request fails.
func soak(args []string) error {
	fs := flag.NewFlagSet("soak", flag.ExitOnError)
	dur := fs.Duration("duration", 30*time.Minute, "how long the load runs")
	every := fs.Duration("interval", 15*time.Second, "time between two readings of /metrics")
	users := fs.Int("users", 256, "users made by setup")
	rebuild := fs.Duration("rebuild", 5*time.Minute, "how often a scenario signs in again (access tokens are short lived)")
	out := fs.String("csv", "", "write every reading to this file")
	_ = fs.Parse(args)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), *dur)
	defer cancel()

	var requests, failures atomic.Int64
	var firstErr atomic.Value
	var wg sync.WaitGroup
	for n, s := range scenarios {
		rate, ok := soakRates[s.name]
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o op
			var built time.Time
			ticker := time.NewTicker(time.Duration(float64(time.Second) / rate))
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
				if o == nil || time.Since(built) > *rebuild {
					var err error
					if o, err = s.build(ctx, e, n, *users); err != nil {
						if ctx.Err() == nil {
							failures.Add(1)
							firstErr.CompareAndSwap(nil, fmt.Errorf("%s: %w", s.name, err))
						}
						o = nil
						continue
					}
					built = time.Now()
				}
				err := o(ctx)
				if ctx.Err() != nil {
					return
				}
				requests.Add(1)
				if err != nil {
					failures.Add(1)
					firstErr.CompareAndSwap(nil, fmt.Errorf("%s: %w", s.name, err))
				}
			}
		}()
	}

	c := newHTTP(1, false)
	var samples []sample
	start := time.Now()
	tick := time.NewTicker(*every)
	defer tick.Stop()
reading:
	for {
		select {
		case <-ctx.Done():
			break reading
		case <-tick.C:
		}
		s, err := scrape(context.Background(), c, e.base)
		if err != nil {
			return fmt.Errorf("reading /metrics: %w", err)
		}
		s.at = time.Since(start)
		samples = append(samples, s)
	}
	wg.Wait()
	if *out != "" {
		var b strings.Builder
		b.WriteString("seconds,rss_bytes,heap_inuse_bytes,goroutines,open_fds,db_in_use,db_max\n")
		for _, s := range samples {
			fmt.Fprintf(&b, "%.0f,%.0f,%.0f,%.0f,%.0f,%.0f,%.0f\n", s.at.Seconds(), s.rss, s.heap, s.goroutines, s.fds, s.connsUsed, s.connsMax)
		}
		if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
			return err
		}
	}

	if len(samples) < 6 {
		return fmt.Errorf("only %d readings: the run is too short to say anything", len(samples))
	}
	// The first fifth is warm-up (caches, the pool, the heap grow to their size).
	rest := samples[len(samples)/5:]
	first, last := rest[:len(rest)/3], rest[len(rest)-len(rest)/3:]
	type check struct {
		name  string
		get   func(sample) float64
		unit  float64
		times float64 // allowed growth as a factor ...
		extra float64 // ... plus this much, in the unit
	}
	checks := []check{
		{"Memory (RSS) MiB", func(s sample) float64 { return s.rss }, 1 << 20, 1.5, 30},
		{"Go heap in use MiB", func(s sample) float64 { return s.heap }, 1 << 20, 1.5, 20},
		{"Goroutines", func(s sample) float64 { return s.goroutines }, 1, 1.25, 20},
		{"Open file descriptors", func(s sample) float64 { return s.fds }, 1, 1.25, 20},
		{"Database connections in use", func(s sample) float64 { return s.connsUsed }, 1, 1.5, 5},
	}
	fmt.Printf("%d requests in %s, %d readings of /metrics, %d failed\n\n", requests.Load(), dur.Round(time.Second), len(samples), failures.Load())
	fmt.Println("| Value | Start (median) | End (median) | Allowed end | Highest | Verdict |")
	fmt.Println("|---|---:|---:|---:|---:|---|")
	bad := false
	for _, ck := range checks {
		a, b := window(first, ck.get)/ck.unit, window(last, ck.get)/ck.unit
		limit := a*ck.times + ck.extra
		top := 0.0
		for _, s := range samples {
			top = max(top, ck.get(s)/ck.unit)
		}
		verdict := "flat"
		if b > limit {
			verdict, bad = "GROWS", true
		}
		fmt.Printf("| %s | %.1f | %.1f | %.1f | %.1f | %s |\n", ck.name, a, b, limit, top, verdict)
	}
	if failures.Load() > 0 {
		fmt.Fprintf(os.Stderr, "\n%d requests failed, the first: %v\n", failures.Load(), firstErr.Load())
		bad = true
	}
	if bad {
		return fmt.Errorf("the soak run failed")
	}
	return nil
}
