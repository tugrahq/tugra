package logsafe_test

import (
	"testing"

	"github.com/tugrahq/tugra/internal/logsafe"
)

func TestCleanWritesOutLineBreaks(t *testing.T) {
	for in, want := range map[string]string{
		"plain":           "plain",
		"":                "",
		"a\nb":            `a\nb`,
		"a\r\nb":          `a\r\nb`,
		"/t/x\nlevel=ERR": `/t/x\nlevel=ERR`,
	} {
		if got := logsafe.Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}
