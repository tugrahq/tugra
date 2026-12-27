package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

// measurement is the outcome of one scenario at one number of workers, as
// `bench run -json` saves it and `bench compare` reads it.
type measurement struct {
	Scenario  string  `json:"scenario"`
	Workers   int     `json:"workers"`
	Requests  int     `json:"requests"`
	Failed    int     `json:"failed"`
	PerSecond float64 `json:"requests_per_second"`
	P50       float64 `json:"p50_ms"`
	P95       float64 `json:"p95_ms"`
	P99       float64 `json:"p99_ms"`
}

func writeMeasurements(path string, all []measurement) error {
	b, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func readMeasurements(path string) ([]measurement, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var all []measurement
	return all, json.Unmarshal(b, &all)
}

// verdict compares one scenario with the previous run. The runners are shared
// and noisy, so only a large change counts: the median latency more than
// maxSlower times and 10 ms above before, or less than 1/maxSlower of the
// requests per second. It returns "" if all is well.
func verdict(prev, cur measurement, maxSlower float64) string {
	switch {
	case cur.Failed > 0:
		return fmt.Sprintf("%d requests failed", cur.Failed)
	case prev.P50 > 0 && cur.P50 > prev.P50*maxSlower && cur.P50 > prev.P50+10:
		return fmt.Sprintf("p50 %.1f ms, was %.1f ms (more than %.1f times)", cur.P50, prev.P50, maxSlower)
	case prev.PerSecond > 0 && cur.PerSecond < prev.PerSecond/maxSlower:
		return fmt.Sprintf("%.0f requests/s, was %.0f (less than 1/%.1f)", cur.PerSecond, prev.PerSecond, maxSlower)
	}
	return ""
}

// compare prints the change against the previous run as a table, and fails
// when a scenario got much slower or failed. Without a previous file it only
// checks the errors.
func compare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	previous := fs.String("previous", "", "file of the previous run (may be missing)")
	current := fs.String("current", "", "file of this run")
	slower := fs.Float64("max-slower", 3, "fail when the median latency is more than this many times the previous one, or the requests per second less than 1/this")
	_ = fs.Parse(args)
	cur, err := readMeasurements(*current)
	if err != nil {
		return err
	}
	var prev []measurement
	if *previous != "" {
		if prev, err = readMeasurements(*previous); err != nil {
			fmt.Fprintf(os.Stderr, "no usable previous run (%v): only the errors are checked\n", err)
			prev = nil
		}
	}
	fmt.Println("| Scenario | Workers | Requests/s | before | p50 ms | before | p99 ms | before | Failed | Verdict |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
	bad := false
	for _, c := range cur {
		var p measurement
		for _, q := range prev {
			if q.Scenario == c.Scenario && q.Workers == c.Workers {
				p = q
			}
		}
		v := verdict(p, c, *slower)
		if v != "" {
			bad = true
		}
		if v == "" {
			v = "ok"
		}
		fmt.Printf("| %s | %d | %.0f | %.0f | %.1f | %.1f | %.1f | %.1f | %d | %s |\n",
			c.Scenario, c.Workers, c.PerSecond, p.PerSecond, c.P50, p.P50, c.P99, p.P99, c.Failed, v)
	}
	if bad {
		return fmt.Errorf("a scenario is much slower than in the previous run, or failed")
	}
	return nil
}
