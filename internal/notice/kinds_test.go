package notice

import (
	"strings"
	"testing"
)

// The queue query that drops the mails of a changed address keeps the rows
// whose kind begins with notice_.
func TestNoticeKindsKeepThePrefix(t *testing.T) {
	kinds := []string{emailChanged.kind}
	for _, w := range byAction {
		kinds = append(kinds, w.kind)
	}
	for _, k := range kinds {
		if !strings.HasPrefix(k, "notice_") {
			t.Errorf("kind %q does not begin with notice_", k)
		}
	}
}
