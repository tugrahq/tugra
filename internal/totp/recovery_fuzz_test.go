package totp

import (
	"strings"
	"testing"
)

func FuzzParseRecoveryCode(f *testing.F) {
	for _, seed := range []string{"abcde-fghjk", "ABCDE FGHJK", "abcdefghjk", "", "abcde-fghj", "abcde-fghjkm", "abcd0-fghjk", "１２３４５-６７８９０", "abcde--fghjk"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, ok := parseRecoveryCode(in)
		if !ok {
			return
		}
		if len(got) != recoveryLength || strings.Trim(got, recoveryAlpha) != "" {
			t.Errorf("%q: %q", in, got)
		}
		// The shown form parses to the same code.
		if again, ok := parseRecoveryCode(FormatRecoveryCode(got)); !ok || again != got {
			t.Errorf("%q: %q does not come back", in, got)
		}
	})
}
