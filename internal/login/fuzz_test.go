package login

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzParseID(f *testing.F) {
	good := newID()
	for _, seed := range []string{good, good[:len(good)-1], good + "=", "", "A", "////", "\x00", "-_-_", string(make([]byte, 64))} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, id string) {
		h, ok := parse(id)
		if ok && (len(h) != 32 || !bytes.Equal(h, hash(id)) || len(id) != 43) {
			t.Fatalf("parse(%q) = %x", id, h)
		}
	})
}

func FuzzReadForm(f *testing.F) {
	for _, seed := range []string{
		"login=ada&password=x&request=r&csrf=c", "login=%zz", "a=1&a=2", "", "%", "login=ada;password=x", "\x00=\x00", strings.Repeat("a=b&", 100),
	} {
		f.Add(seed, "application/x-www-form-urlencoded")
	}
	f.Add("login=ada", "multipart/form-data; boundary=x")
	f.Add("login=ada", "application/x-www-form-urlencoded; charset=\x00")
	f.Fuzz(func(t *testing.T, body, contentType string) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		values, ok := readForm(w, r)
		switch {
		case ok && values == nil:
			t.Fatal("no values for an accepted form")
		case !ok && (w.Code < 400 || w.Header().Get("Location") != ""):
			t.Fatalf("a refused form got status %d", w.Code)
		}
	})
}
