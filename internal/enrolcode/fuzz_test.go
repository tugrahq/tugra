package enrolcode

import "testing"

// FuzzNormalise: whatever a person types, the result is the eight digits of a
// code or nothing, and a code in its shown form is always read.
func FuzzNormalise(f *testing.F) {
	for _, seed := range []string{"", "12345678", "1234 5678", "1234-5678", " 1234  5678 ", "1234567", "123456789", "1234 56a8", "١٢٣٤٥٦٧٨", "\x00\x00"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got, ok := normalise(input)
		if !ok {
			if got != "" {
				t.Fatalf("%q: %q with no code", input, got)
			}
			return
		}
		if len(got) != digits || got != trimDigits(got) {
			t.Fatalf("%q: %q is no code", input, got)
		}
		if again, ok := normalise(Format(got)); !ok || again != got {
			t.Fatalf("%q does not come back from its form %q", got, Format(got))
		}
	})
}

func trimDigits(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			out = append(out, s[i])
		}
	}
	return string(out)
}
