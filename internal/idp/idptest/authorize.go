package idptest

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
)

// Callback is what the fake sends the browser back to the application with:
// the redirect of Google (a GET with a query) or the form of Apple (a POST).
type Callback struct {
	Method string // GET or POST
	// URL is the redirect URI the browser goes to.
	URL string
	// Values are the query (GET) or the form fields (POST): code, state, error,
	// and for the first Apple sign-in of a person, user.
	Values url.Values
}

var (
	formAction = regexp.MustCompile(`<form[^>]*action="([^"]*)"`)
	formInput  = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

// Authorize does what the browser does at the authorization URL when the
// person approves: it asks the fake and returns where the browser would go
// next. The fake must not be in manual approval mode.
func (f *Fake) Authorize(authURL string) (Callback, error) {
	c := *f.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Get(authURL)
	if err != nil {
		return Callback{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch resp.StatusCode {
	case http.StatusSeeOther, http.StatusFound:
		u, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			return Callback{}, err
		}
		q := u.Query()
		u.RawQuery = ""
		return Callback{Method: http.MethodGet, URL: u.String(), Values: q}, nil
	case http.StatusOK:
		m := formAction.FindSubmatch(body)
		if m == nil || bytes.Contains(body, []byte(`name="decision"`)) {
			return Callback{}, errors.New("idptest: no form in the answer (manual approval?)")
		}
		cb := Callback{Method: http.MethodPost, URL: html.UnescapeString(string(m[1])), Values: url.Values{}}
		for _, in := range formInput.FindAllSubmatch(body, -1) {
			cb.Values.Set(html.UnescapeString(string(in[1])), html.UnescapeString(string(in[2])))
		}
		return cb, nil
	}
	return Callback{}, fmt.Errorf("idptest: authorization answered %d: %s", resp.StatusCode, body)
}
