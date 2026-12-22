// Command bench measures a running Tugra: requests per second and latency of
// the main endpoints. It is test tooling and not part of the release. Use
// scripts/bench/run.sh, which starts PostgreSQL and Tugra with fixed limits,
// runs this program and reads memory, image size and start time.
//
//	bench setup   creates the users that the other commands need
//	bench run     runs the scenarios and prints a Markdown table
//	bench mkhash  prints an argon2id hash with a given cost (see docs/sizing.md)
//	bench hash    times the hash cost settings on this machine, without Tugra
//	bench compare checks `run -json` files of two runs against each other (nightly trend)
//	bench soak    constant load for a long time, and checks that memory and goroutines stay flat
//
// Settings come from the environment: BENCH_URL (public URL of Tugra),
// PROVISIONER_SECRET and BACKEND_SECRET, WEB_SECRET (client secrets of
// scripts/bench/tugra.yaml) and BENCH_PASSWORD (password of every user).
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bench setup | run | compare | soak | mkhash | hash")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "setup":
		err = setup(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	case "mkhash":
		err = mkhash(os.Args[2:])
	case "hash":
		err = hashCost(os.Args[2:])
	case "compare":
		err = compare(os.Args[2:])
	case "soak":
		err = soak(os.Args[2:])
	case "verify":
		err = verifyCost(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench:", err)
		os.Exit(1)
	}
}
