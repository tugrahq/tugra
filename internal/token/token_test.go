package token

import (
	"reflect"
	"testing"
)

func TestAccessTokenHash(t *testing.T) {
	// The example of OpenID Connect Core, appendix A.3.
	if got := AccessTokenHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"); got != "77QmUPtjPfzWtF2AnpK9RQ" {
		t.Errorf("at_hash %q", got)
	}
}

func TestProfileClaims(t *testing.T) {
	p := Profile{
		Subject: "u1", Email: "ada@acme.com", Username: "ada", Name: "Ada",
		Roles: []string{"accountant"}, Permissions: []string{"invoice:read", "tugra:users:read"}, Metadata: map[string]any{"department": "finance"},
	}
	tests := []struct {
		scopes []string
		want   map[string]any
	}{
		{nil, map[string]any{"sub": "u1"}},
		{[]string{"openid"}, map[string]any{"sub": "u1"}},
		{[]string{"offline_access"}, map[string]any{"sub": "u1"}},
		{[]string{"openid", "profile"}, map[string]any{
			"sub": "u1", "name": "Ada", "preferred_username": "ada", "roles": []string{"accountant"}, "permissions": []string{"invoice:read"},
			"metadata": map[string]any{"department": "finance"},
		}},
		{[]string{"openid", "email"}, map[string]any{"sub": "u1", "email": "ada@acme.com", "email_verified": false}},
	}
	for _, tt := range tests {
		if got := p.Claims(tt.scopes); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%v: %v, want %v", tt.scopes, got, tt.want)
		}
	}
	empty := Profile{Subject: "u2"}.Claims([]string{"openid", "profile", "email"})
	if !reflect.DeepEqual(empty, map[string]any{"sub": "u2", "roles": []string{}, "permissions": []string{}}) {
		t.Errorf("a user with nothing: %v", empty)
	}
}
