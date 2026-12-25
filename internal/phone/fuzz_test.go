package phone_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/phone"
)

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"+905551234567", "+90 (555) 123-45.67", "", "+", "0555", "+٩٠٥", "+90\x00555", strings.Repeat("+", 40), "++90555123456", " +1 202 555 0143 "} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := phone.Normalize(raw)
		if err != nil {
			return
		}
		// Whatever is accepted is E.164: a plus, a first digit that is not zero, 7 to 15 digits, and nothing else.
		if len(got) < 8 || len(got) > 16 || got[0] != '+' || got[1] == '0' {
			t.Fatalf("%q gives %q", raw, got)
		}
		for _, c := range got[1:] {
			if c < '0' || c > '9' {
				t.Fatalf("%q gives %q", raw, got)
			}
		}
		if again, err := phone.Normalize(got); err != nil || again != got {
			t.Fatalf("%q is not stable: %q %v", got, again, err)
		}
	})
}

func FuzzCode(f *testing.F) {
	for _, s := range []string{"123456", "123 456", "123-456", "", "12345", "1234567", "١٢٣٤٥٦", "12 34 56 78"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if got, ok := phone.NormalizeCode(raw); ok && (len(got) != 6 || strings.Trim(got, "0123456789") != "") {
			t.Fatalf("%q gives %q", raw, got)
		}
	})
}
