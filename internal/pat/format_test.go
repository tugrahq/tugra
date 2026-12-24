package pat_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/pat"
)

// The pattern that the documentation tells to register at a secret scanner.
var scannerPattern = regexp.MustCompile(`^tgt_pat_[a-z2-7]{16}_[a-z2-7]{52}$`)

func TestGenerateAndParse(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		id, secret, text := pat.Generate()
		if !scannerPattern.MatchString(text) {
			t.Fatalf("token %q does not match the documented pattern", text)
		}
		if text != "tgt_pat_"+id+"_"+secret {
			t.Fatalf("token %q is not made of %q and %q", text, id, secret)
		}
		gotID, gotSecret, ok := pat.Parse(text)
		if !ok || gotID != id || gotSecret != secret {
			t.Fatalf("Parse(%q) = %q, %q, %v", text, gotID, gotSecret, ok)
		}
		if !pat.Looks(text) || seen[text] {
			t.Fatalf("token %q is not recognised or repeats", text)
		}
		seen[text] = true
	}
}

func TestParseRefusesWhatIsNotExact(t *testing.T) {
	_, _, text := pat.Generate()
	for name, bad := range map[string]string{
		"empty":         "",
		"prefix only":   pat.Prefix,
		"no prefix":     strings.TrimPrefix(text, pat.Prefix),
		"upper case":    strings.ToUpper(text),
		"short":         text[:len(text)-1],
		"long":          text + "a",
		"wrong divider": strings.Replace(text, "_", "-", 2),
		"digit 1":       text[:len(pat.Prefix)] + "1" + text[len(pat.Prefix)+1:],
		"space":         text + " ",
		"newline":       text[:len(text)-1] + "\n",
		"jwt":           "eyJhbGciOiJSUzI1NiJ9.e30.c2ln",
		"dots":          pat.Prefix + strings.Repeat(".", 69),
	} {
		if _, _, ok := pat.Parse(bad); ok {
			t.Errorf("%s: %q was accepted", name, bad)
		}
	}
	if pat.Looks("eyJhbGciOiJSUzI1NiJ9.e30.c2ln") {
		t.Error("a JWT looks like a personal access token")
	}
}

func TestHashIsSHA256OfTheSecret(t *testing.T) {
	// SHA-256 of "abc".
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	got := pat.Hash("abc")
	if len(got) != 32 {
		t.Fatalf("%d bytes", len(got))
	}
	if hex := regexp.MustCompile("..").FindAllString(want, -1); len(hex) != 32 {
		t.Fatal("bad fixture")
	}
	if toHex(got) != want {
		t.Errorf("hash %x", got)
	}
}

func toHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

func FuzzParse(f *testing.F) {
	_, _, text := pat.Generate()
	for _, seed := range []string{"", text, pat.Prefix, "tgt_pat_aaaaaaaaaaaaaaaa_" + strings.Repeat("b", 52), text[:30], strings.ToUpper(text)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		id, secret, ok := pat.Parse(in)
		if !ok {
			return
		}
		// What is accepted is exactly the documented form, and Parse and the
		// text agree.
		if !scannerPattern.MatchString(in) || in != pat.Prefix+id+"_"+secret {
			t.Fatalf("Parse accepted %q as %q, %q", in, id, secret)
		}
	})
}
