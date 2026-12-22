// Package memlimit sets the memory limit of the Go runtime from the memory
// limit of the container. Without it the garbage collector lets garbage pile up
// until the container is killed, and the peak of a burst of password hashes
// (docs/sizing.md) can pass the limit. It uses only the standard library.
package memlimit

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// Ratio is the share of the container limit that the Go heap may use. The rest
// is for the stacks, the runtime and the memory that the collector does not
// count.
const Ratio = 0.8

// noLimit is how cgroup v1 reports that there is no limit (a huge number), and
// the cutoff above which a value is taken to mean none.
const noLimit = 1 << 60

// Set sets the Go memory limit to Ratio of the memory limit of the container. It
// does nothing when GOMEMLIMIT is set (the operator decides) or when there is no
// limit. It returns the limit in bytes that it set, or 0.
func Set(getenv func(string) string, root string) int64 {
	if getenv("GOMEMLIMIT") != "" {
		return 0
	}
	limit := containerLimit(root)
	if limit <= 0 {
		return 0
	}
	soft := int64(float64(limit) * Ratio)
	debug.SetMemoryLimit(soft)
	return soft
}

// containerLimit reads the memory limit of the cgroup under root (normally
// /sys/fs/cgroup): cgroup v2 first, then v1. It returns 0 for no limit.
func containerLimit(root string) int64 {
	for _, file := range []string{"memory.max", "memory/memory.limit_in_bytes"} {
		b, err := os.ReadFile(root + "/" + file)
		if err != nil {
			continue
		}
		v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || v <= 0 || v >= noLimit { // "max" does not parse
			return 0
		}
		return v
	}
	return 0
}
