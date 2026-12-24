package signin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzReadJSON(f *testing.F) {
	for _, seed := range []string{
		`{"username":"a","password":"b"}`,
		`{"username":"a","password":"b"} {}`,
		`{"username":"a","password":"b"}x`,
		`{"password":`, ``, `null`, `[]`, `"s"`, `{"password":"\ud800"}`, `{"a":{"a":{"a":{"a":1}}}}`,
		"{\"password\":\"\x00\"}", `{"username":1e999}`,
	} {
		f.Add(seed, "application/json")
	}
	f.Add(`{}`, "text/plain")
	f.Add(`{}`, "application/json; charset=\x00")
	f.Fuzz(func(t *testing.T, body, contentType string) {
		for _, into := range []any{new(signInRequest), new(signOutRequest), new(changePasswordRequest), new(challengeRequest), new(selfRequest), new(socialRequest), new(socialNonceRequest)} {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			r.Header.Set("Content-Type", contentType)
			w := httptest.NewRecorder()
			if ok := readJSON(w, r, into); !ok && w.Code != http.StatusBadRequest {
				t.Fatalf("a refused body got status %d", w.Code)
			}
		}
	})
}
