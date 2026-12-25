package passkey

import (
	"testing"
	"unicode/utf8"
)

func FuzzCleanName(f *testing.F) {
	for _, seed := range []string{"", "My laptop", "  padded  ", "a\x00b", "tab\there", "日本語のキー", "\xff\xfe", "emoji \U0001F511"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, ok := cleanName(in)
		if !ok {
			return
		}
		if got == "" || !utf8.ValidString(got) || utf8.RuneCountInString(got) > maxName {
			t.Errorf("%q: %q", in, got)
		}
		for _, r := range got {
			if r < ' ' && r != '\t' || r == 0x7f {
				// Control characters are refused, except white space that the
				// trim leaves inside the name.
				if r != ' ' {
					t.Errorf("%q: control character in %q", in, got)
				}
			}
		}
	})
}

func FuzzParseCreation(f *testing.F) {
	f.Add([]byte(`{"id":"AA","rawId":"AA","type":"public-key","response":{"attestationObject":"o2NmbXRkbm9uZQ","clientDataJSON":"e30"}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := parseCreation(in)
		if err == nil && got == nil {
			t.Error("no error and no result")
		}
	})
}
