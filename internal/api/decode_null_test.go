package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// A body that is null is refused instead of being read as the empty value.
func TestDecodeRefusesNull(t *testing.T) {
	for _, body := range []string{`null`, ` null `} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		_, err := decode[roleInput](&call{w: httptest.NewRecorder(), r: r})
		if !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: err = %v, want invalid", body, err)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"id":"a","name":"x","permissions":[]}`))
	r.Header.Set("Content-Type", "application/json")
	if _, err := decode[roleInput](&call{w: httptest.NewRecorder(), r: r}); err != nil {
		t.Errorf("a valid body: %v", err)
	}
}
