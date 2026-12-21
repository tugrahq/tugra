package mail_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/mail"
)

func FuzzValidAddress(f *testing.F) {
	for _, s := range []string{"a@example.com", "a@example.com\r\n", "<a@b>", "@", "a@[127.0.0.1]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if mail.ValidAddress(s) && (strings.ContainsAny(s, " \t\r\n<>,;:\"\\") || strings.Count(s, "@") != 1 || len(s) > 254) {
			t.Errorf("accepted %q", s)
		}
	})
}
