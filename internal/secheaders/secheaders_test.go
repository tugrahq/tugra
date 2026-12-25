package secheaders_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/secheaders"
)

func TestDefaultTurnsEveryFeatureOffAndKeepsTheAnswerToItself(t *testing.T) {
	h := http.Header{}
	secheaders.Default(h)
	if got := h.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("Cross-Origin-Resource-Policy = %q", got)
	}
	policy := h.Get("Permissions-Policy")
	for _, feature := range []string{"camera", "microphone", "geolocation", "payment", "usb", "fullscreen", "browsing-topics"} {
		if !strings.Contains(policy, feature+"=()") {
			t.Errorf("%s is not turned off: %q", feature, policy)
		}
	}
	// A feature that is allowed for somebody would defeat the point.
	if strings.Contains(policy, "self") || strings.Contains(policy, "*") || strings.Contains(policy, "http") {
		t.Errorf("a feature is allowed: %q", policy)
	}
	// Copying a secret to the clipboard is a feature of the panel that is not
	// switched off.
	if strings.Contains(policy, "clipboard") {
		t.Errorf("the panel copies secrets to the clipboard: %q", policy)
	}
}

func TestReadableByOtherOrigins(t *testing.T) {
	h := http.Header{}
	secheaders.Default(h)
	secheaders.ReadableByOtherOrigins(h)
	if got := h.Get("Cross-Origin-Resource-Policy"); got != "cross-origin" {
		t.Errorf("Cross-Origin-Resource-Policy = %q", got)
	}
	if h.Get("Permissions-Policy") == "" {
		t.Error("the Permissions-Policy is gone")
	}
}

func TestIsolateWindow(t *testing.T) {
	h := http.Header{}
	secheaders.IsolateWindow(h)
	if got := h.Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Errorf("Cross-Origin-Opener-Policy = %q", got)
	}
}

func TestAllowPasskeysOpensOnlyThePasskeyFeaturesToThePage(t *testing.T) {
	h := http.Header{}
	secheaders.Default(h)
	secheaders.AllowPasskeys(h)
	policy := h.Get("Permissions-Policy")
	for _, want := range []string{"publickey-credentials-create=(self)", "publickey-credentials-get=(self)", "camera=()", "usb=()", "payment=()"} {
		if !strings.Contains(policy, want) {
			t.Errorf("%q is missing from %q", want, policy)
		}
	}
	if strings.Contains(policy, "*") || strings.Contains(policy, "http") || strings.Count(policy, "(self)") != 2 {
		t.Errorf("more is allowed than the passkeys: %q", policy)
	}
}
