package suspicious_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/suspicious"
)

func FuzzBrowser(f *testing.F) {
	f.Add("Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0")
	f.Add("")
	f.Add("curl/8.5.0")
	f.Add("\x00\xff Chrome/ Safari/ Windows")
	f.Fuzz(func(t *testing.T, ua string) {
		got := suspicious.Browser(ua)
		if !utf8.ValidString(got) || len(got) > 64 {
			t.Fatalf("%q", got)
		}
		if got != "" && !strings.Contains(got, " on ") {
			t.Fatalf("%q has no platform", got)
		}
	})
}
