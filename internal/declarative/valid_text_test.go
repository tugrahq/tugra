package declarative

import "testing"

func TestValidText(t *testing.T) {
	for s, want := range map[string]bool{
		"":                   true,
		"plain":              true,
		"ünïcode ✓":          true,
		"a\x00b":             false,
		"\xff\xfe":           false,
		"ok\x80":             false,
		"replacement \ufffd": true,
	} {
		if got := validText(s); got != want {
			t.Errorf("validText(%q) = %v, want %v", s, got, want)
		}
	}
}
