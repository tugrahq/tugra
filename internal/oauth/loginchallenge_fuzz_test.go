package oauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The bodies of accept and reject are the parameters of a login challenge that
// an application sends.
func FuzzLoginBody(f *testing.F) {
	for _, seed := range []string{
		`{"subject":"a","auth_time":1,"context":{"a":1}}`, `{"context":{"a":"\u0000"}}`, `{"context":{"\u0000":1}}`,
		`{"context":[1]}`, `{"context":null}`, `{"auth_time":1e99}`, `{"error":"access_denied"}`, `{} {}`, ``, `null`, "{\"context\":{\"a\":\"\xff\"}}",
	} {
		f.Add(seed, "application/json")
	}
	f.Add(`{}`, "application/json; charset=\x00")
	f.Fuzz(func(t *testing.T, body, contentType string) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		var into struct {
			Subject  string          `json:"subject"`
			AuthTime int64           `json:"auth_time"`
			Context  json.RawMessage `json:"context"`
			Error    string          `json:"error"`
		}
		if !readLoginBody(w, r, &into) {
			if w.Code != http.StatusBadRequest {
				t.Fatalf("a refused body got status %d", w.Code)
			}
			return
		}
		got, ok := parseLoginContext(into.Context)
		if ok && got != nil && (len(got) > maxLoginContext || !json.Valid(got) || !bytes.HasPrefix(got, []byte("{"))) {
			t.Fatalf("accepted context %q", got)
		}
	})
}
