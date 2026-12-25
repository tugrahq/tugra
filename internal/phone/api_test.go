package phone_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// call calls the management API with the token of a realm.
func (f *fixture) call(t *testing.T, realm, method, path string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(method, f.url+"/api/v1/tenants/"+realm+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+f.tokens[realm])
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (f *fixture) want(t *testing.T, status int, realm, method, path string, body any) map[string]any {
	t.Helper()
	got, out := f.call(t, realm, method, path, body)
	if got != status {
		t.Fatalf("%s %s: %d %v, want %d", method, path, got, out, status)
	}
	return out
}

func TestTheWebhookIsSetThroughTheManagementApi(t *testing.T) {
	f := newFixture(t)
	system := directory.SystemTenant
	f.want(t, http.StatusNotFound, system, "GET", "/sms", nil)
	// Only the system realm has the setting.
	f.want(t, http.StatusForbidden, "acme", "GET", "/sms", nil)
	f.want(t, http.StatusForbidden, "acme", "PUT", "/sms", map[string]any{"webhook_url": f.hook.srv.URL, "secret": secret})
	f.want(t, http.StatusBadRequest, system, "PUT", "/sms", map[string]any{"webhook_url": "http://example.com/x", "secret": secret})
	f.want(t, http.StatusBadRequest, system, "PUT", "/sms", map[string]any{"webhook_url": f.hook.srv.URL})
	f.want(t, http.StatusBadRequest, system, "PUT", "/sms", map[string]any{"webhook_url": f.hook.srv.URL, "secret": "short"})
	got := f.want(t, http.StatusOK, system, "PUT", "/sms", map[string]any{"webhook_url": f.hook.srv.URL + "/send", "secret": secret})
	if got["webhook_url"] != f.hook.srv.URL+"/send" || got["secret_set"] != true || strings.Contains(toString(got), secret) {
		t.Errorf("%v", got)
	}
	if again := f.want(t, http.StatusOK, system, "GET", "/sms", nil); strings.Contains(toString(again), secret) {
		t.Errorf("the secret is read back: %v", again)
	}
	if !f.service.Offered(ctx) {
		t.Error("not offered")
	}
	// A test message goes to the webhook, signed, and is limited.
	f.want(t, http.StatusNoContent, system, "POST", "/sms/test", map[string]any{"to": "+90 555 123 45 67"})
	if m := f.hook.messages(); len(m) != 1 || m[0].Message.To != number {
		t.Fatalf("%+v", m)
	}
	f.want(t, http.StatusBadRequest, system, "POST", "/sms/test", map[string]any{"to": "nope"})
	f.hook.status.Store(http.StatusBadGateway)
	got = f.want(t, http.StatusUnprocessableEntity, system, "POST", "/sms/test", map[string]any{"to": number})
	if got["error"] != "sms_failed" {
		t.Errorf("%v", got)
	}
	f.want(t, http.StatusNoContent, system, "DELETE", "/sms", nil)
	f.want(t, http.StatusNotFound, system, "DELETE", "/sms", nil)
	f.want(t, http.StatusConflict, system, "POST", "/sms/test", map[string]any{"to": number})
	// The events do not hold the address, the secret or the number.
	rows, err := f.pool.Query(ctx, `SELECT details::text FROM audit_events WHERE action LIKE 'sms.%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		n++
		if strings.Contains(d, secret) || strings.Contains(d, number) || strings.Contains(d, f.hook.srv.URL) {
			t.Errorf("an event holds a secret: %s", d)
		}
	}
	if n == 0 {
		t.Error("no events")
	}
}

func toString(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }

func TestAdministratorsManageThePhoneOfAUser(t *testing.T) {
	f := newFixture(t)
	user := "/users/" + f.users["ada"].Subject()
	// Without a webhook the routes of the feature answer, the number can be kept.
	f.want(t, http.StatusConflict, "acme", "POST", user+"/phone/verification", nil)
	f.want(t, http.StatusNotFound, "acme", "DELETE", user+"/phone", nil)
	f.want(t, http.StatusBadRequest, "acme", "PUT", user+"/phone", map[string]any{"phone_number": "12"})
	got := f.want(t, http.StatusOK, "acme", "PUT", user+"/phone", map[string]any{"phone_number": "+90 555 123 45 67"})
	if got["phone_number"] != number || got["phone_number_verified"] != false {
		t.Errorf("%v", got)
	}
	read := f.want(t, http.StatusOK, "acme", "GET", user, nil)
	if read["phone_number"] != number || read["phone_number_verified"] != false {
		t.Errorf("%v", read)
	}
	if other := f.want(t, http.StatusOK, "acme", "GET", "/users/"+f.users["bob"].Subject(), nil); other["phone_number"] != nil {
		t.Errorf("bob: %v", other)
	}
	list := f.want(t, http.StatusOK, "acme", "GET", "/users", nil)
	if !strings.Contains(toString(list), number) {
		t.Errorf("the list does not show the number: %v", list)
	}
	f.configure(t)
	f.want(t, http.StatusNoContent, "acme", "POST", user+"/phone/verification", nil)
	f.deliver(t)
	code := f.hook.code(t)
	if err := f.service.Verify(ctx, "acme", f.id("ada"), code); err != nil {
		t.Fatal(err)
	}
	if read := f.want(t, http.StatusOK, "acme", "GET", user, nil); read["phone_number_verified"] != true {
		t.Errorf("%v", read)
	}
	f.want(t, http.StatusConflict, "acme", "POST", user+"/phone/verification", nil)
	// The system realm has no phone numbers, and another tenant's user is not found.
	f.want(t, http.StatusNotFound, directory.SystemTenant, "PUT", user+"/phone", map[string]any{"phone_number": number})
	f.want(t, http.StatusNotFound, "globex", "PUT", user+"/phone", map[string]any{"phone_number": number})
	f.want(t, http.StatusNoContent, "acme", "DELETE", user+"/phone", nil)
	if read := f.want(t, http.StatusOK, "acme", "GET", user, nil); read["phone_number"] != nil || read["phone_number_verified"] != false {
		t.Errorf("%v", read)
	}
	// The number is in no event.
	var n int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE details::text LIKE '%+90%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d events hold a number: %v", n, err)
	}
}

func TestThePhoneRoutesRefuseWhatTheyCannotDo(t *testing.T) {
	f := newFixture(t)
	f.configure(t)
	missing := "/users/00000000-0000-4000-8000-000000000000"
	for _, tc := range [][2]string{{"PUT", "/phone"}, {"DELETE", "/phone"}, {"POST", "/phone/verification"}} {
		f.want(t, http.StatusNotFound, "acme", tc[0], missing+tc[1], map[string]any{"phone_number": number})
		f.want(t, http.StatusNotFound, "acme", tc[0], "/users/not-a-user"+tc[1], map[string]any{"phone_number": number})
	}
	user := "/users/" + f.users["ada"].Subject()
	f.want(t, http.StatusConflict, "acme", "POST", user+"/phone/verification", nil)
	f.want(t, http.StatusBadRequest, "acme", "PUT", user+"/phone", map[string]any{"phone_number": number, "extra": 1})
	// A webhook that refuses the message is tried again, and the request is not held up.
	f.hook.status.Store(http.StatusBadGateway)
	f.want(t, http.StatusOK, "acme", "PUT", user+"/phone", map[string]any{"phone_number": number})
	f.want(t, http.StatusNoContent, "acme", "POST", user+"/phone/verification", nil)
	// The test message is limited.
	f.hook.status.Store(http.StatusOK)
	limited := false
	for range 8 {
		if c, _ := f.call(t, directory.SystemTenant, "POST", "/sms/test", map[string]any{"to": number}); c == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Error("the test message is not limited")
	}
}
