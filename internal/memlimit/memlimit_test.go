package memlimit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func cgroup(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestContainerLimit(t *testing.T) {
	const mib = 1 << 20
	for name, c := range map[string]struct {
		files map[string]string
		want  int64
	}{
		"v2":           {map[string]string{"memory.max": "268435456\n"}, 256 * mib},
		"v2 no limit":  {map[string]string{"memory.max": "max\n"}, 0},
		"v1":           {map[string]string{"memory/memory.limit_in_bytes": "536870912\n"}, 512 * mib},
		"v1 no limit":  {map[string]string{"memory/memory.limit_in_bytes": "9223372036854771712\n"}, 0},
		"no cgroup":    {nil, 0},
		"garbage":      {map[string]string{"memory.max": "x"}, 0},
		"v2 beats v1":  {map[string]string{"memory.max": "268435456", "memory/memory.limit_in_bytes": "1"}, 256 * mib},
		"zero is none": {map[string]string{"memory.max": "0"}, 0},
	} {
		if got := containerLimit(cgroup(t, c.files)); got != c.want {
			t.Errorf("%s: limit = %d, want %d", name, got, c.want)
		}
	}
}

func TestSet(t *testing.T) {
	const soft = 214748364 // 80% of 256 MiB, rounded down
	old := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(old)
	root := cgroup(t, map[string]string{"memory.max": "268435456"})
	none := func(string) string { return "" }

	if got := Set(none, root); got != soft {
		t.Fatalf("Set = %d, want %d", got, soft)
	}
	if got := debug.SetMemoryLimit(-1); got != soft {
		t.Errorf("runtime limit = %d", got)
	}

	debug.SetMemoryLimit(old)
	if got := Set(func(k string) string { return map[string]string{"GOMEMLIMIT": "100MiB"}[k] }, root); got != 0 {
		t.Errorf("Set with GOMEMLIMIT = %d, want 0 (the operator decides)", got)
	}
	if got := debug.SetMemoryLimit(-1); got != old {
		t.Errorf("runtime limit changed to %d although GOMEMLIMIT is set", got)
	}
	if got := Set(none, cgroup(t, nil)); got != 0 {
		t.Errorf("Set without a limit = %d", got)
	}
}
