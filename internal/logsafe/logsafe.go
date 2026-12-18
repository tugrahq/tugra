// Package logsafe cleans values that come from a request before they are logged.
package logsafe

import "strings"

// Clean returns s with every line break written out as \n or \r, so a value
// from a request cannot start a new line in a log. The JSON log handler escapes
// these characters already; Clean keeps the logs safe when the handler is
// replaced by one that does not.
func Clean(s string) string {
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, "\r", `\r`)
}
