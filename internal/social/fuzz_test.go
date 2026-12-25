package social

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/idp"
)

// FuzzCallbackParams feeds what a provider (or anybody) can send to the callback
// to the code that reads it: the form, the one-value rule, and the name of
// Apple. Nothing may panic, a refusal always answers with a page, and a value is
// only taken when it is single.
func FuzzCallbackParams(f *testing.F) {
	f.Add("application/x-www-form-urlencoded", "state=a&code=b", "state=a&code=b", `{"name":{"firstName":"A","lastName":"B"}}`)
	f.Add("application/x-www-form-urlencoded; charset=utf-8", "state=a&state=b", "error=access_denied", "")
	f.Add("application/json", `{"state":"a"}`, "", "{")
	f.Add("", "%zz", "state=%00", `{"name":{"firstName":"`+strings.Repeat("a", 500)+`"}}`)
	f.Fuzz(func(t *testing.T, contentType, body, query, user string) {
		if _, err := url.ParseQuery(query); err != nil {
			query = ""
		}
		r := &http.Request{
			Method: http.MethodPost, URL: &url.URL{Path: "/login/social/apple/callback", RawQuery: query},
			Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(strings.NewReader(body)),
		}
		w := httptest.NewRecorder()
		values, ok := readForm(w, r)
		if ok {
			if w.Body.Len() != 0 {
				t.Fatalf("answered and accepted: %q", w.Body.String())
			}
			// Only the body is the form: the query of the URL is not a field of it.
			if want, err := url.ParseQuery(body); err == nil && len(want) != len(values) {
				t.Fatalf("form %v for body %q", values, body)
			}
			for _, name := range []string{"state", "code", "error", "user"} {
				v, single := single(values, name)
				if single && len(values[name]) > 1 {
					t.Fatalf("%s: %d values taken as one", name, len(values[name]))
				}
				_ = v
			}
		} else if w.Code < 400 || w.Code >= 500 {
			t.Fatalf("a refusal with status %d", w.Code)
		}
		// The limit is 200 characters, not bytes (cleanName).
		if got := idp.ParseAppleUser(user); utf8.RuneCountInString(got) > 200 {
			t.Fatalf("a name of %d characters", utf8.RuneCountInString(got))
		}
	})
}
