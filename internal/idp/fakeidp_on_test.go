//go:build fakeidp

package idp

import (
	"strings"
	"testing"
)

func TestFakeBuildPointsAtTheFake(t *testing.T) {
	t.Setenv(fakeVar, "http://127.0.0.1:9/")
	p, _ := Default(nil).Provider("apple")
	if got := p.AuthURL(AuthParams{}); !strings.HasPrefix(got, "http://127.0.0.1:9/apple/auth?") {
		t.Errorf("auth URL = %s", got)
	}
	t.Setenv(fakeVar, "")
	p, _ = Default(nil).Provider("apple")
	if got := p.AuthURL(AuthParams{}); !strings.HasPrefix(got, appleEndpoints.Authorization+"?") {
		t.Errorf("auth URL = %s", got)
	}
}
