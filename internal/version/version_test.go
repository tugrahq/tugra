package version

import "testing"

func TestString(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })

	Version = "0.1.0"
	if got := String(); got != "0.1.0" {
		t.Errorf("String() = %q", got)
	}
	Version = ""
	if got := String(); got != "dev" {
		t.Errorf("an empty version must read dev, got %q", got)
	}
}
