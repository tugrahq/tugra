package sms_test

import (
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/sms"
)

func FuzzVerify(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	body := []byte(`{"to":"+905551234567","text":"x","tenant":"acme","request_id":"r"}`)
	f.Add(sms.Sign("a secret of sixteen", now, body), body)
	f.Add(strings.ReplaceAll(sms.Sign("a secret of sixteen", now, body), ",", " , "), body)
	f.Add("", body)
	f.Add("t=1,v1=", body)
	f.Add("t=99999999999999999999,v1=zz", body)
	f.Add("t=,v1=,t=,v1=", body)
	f.Add(strings.Repeat("t=1,", 1000), body)
	f.Fuzz(func(t *testing.T, header string, b []byte) {
		// It never panics, and a header without the signature that this package makes for the body does
		// not verify. Spaces and other parts around that signature are allowed.
		ok := sms.Verify("a secret of sixteen", header, b, now, time.Minute)
		_, signature, _ := strings.Cut(sms.Sign("a secret of sixteen", time.Unix(parsedTime(header), 0), b), ",")
		if ok && !strings.Contains(header, signature) {
			t.Fatalf("%q verifies for %q", header, b)
		}
	})
}

// parsedTime reads the timestamp of a header that verified.
func parsedTime(h string) int64 {
	var n int64
	for _, part := range strings.Split(h, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(part), "t="); ok {
			n = 0
			for _, c := range v {
				n = n*10 + int64(c-'0')
			}
		}
	}
	return n
}

func TestSignIsStable(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	got := sms.Sign("a secret of sixteen", at, []byte("{}"))
	if !strings.HasPrefix(got, "t=1800000000,v1=") || len(got) != len("t=1800000000,v1=")+64 {
		t.Fatalf("%q", got)
	}
	if !sms.Verify("a secret of sixteen", got, []byte("{}"), at, time.Second) {
		t.Fatal("does not verify")
	}
}
