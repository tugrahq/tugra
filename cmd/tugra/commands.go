package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/version"
)

const configUsage = "usage: tugra config check <file>"

// executeVersion runs `tugra version`: the version, the commit and the version
// of Go that built the binary, one per line.
func executeVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		_, _ = fmt.Fprintln(stderr, "usage: tugra version")
		return 2
	}
	_, _ = fmt.Fprintf(stdout, "tugra %s\ncommit %s\ngo %s\n", version.String(), version.CommitID(), version.GoVersion())
	return 0
}

// executeConfig runs `tugra config check <file>`. It reads the file as the
// server does at startup, so a file that fails here fails there with the same
// message, and it needs no database, no network and none of the TUGRA_ settings.
// A reference ${NAME} or ${file:path} has to resolve where the command runs.
// It returns 0 for a file that is right, 1 for one that is not and 2 for a wrong
// command line.
func executeConfig(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "check" || args[1] == "" {
		_, _ = fmt.Fprintln(stderr, configUsage)
		return 2
	}
	path := args[1]
	report, err := declarative.Check(path)
	if err != nil {
		// The message of run, which logs it as "error".
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", path, err)
		return 1
	}
	_, _ = fmt.Fprint(stdout, formatReport(path, report))
	return 0
}

// formatReport words a report. It names objects and variables, never values.
func formatReport(path string, r declarative.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: the file is valid.\n", path)
	fmt.Fprintf(&b, "  tenants: %d, permissions: %d, roles: %d, clients: %d, system clients: %d\n",
		r.Tenants, r.Permissions, r.Roles, r.Clients, r.SystemClients)
	list := func(title string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "  %s:\n", title)
		for _, item := range items {
			fmt.Fprintf(&b, "    %s\n", item)
		}
	}
	list("environment variables it reads", r.Variables)
	list("files it reads", r.Files)
	list("identity providers it defines", r.IdentityProviders)
	list("objects that claim an existing one (adopt)", r.Adopt)
	list("references to objects that the file does not define, which have to exist when it is applied", r.Outside)
	b.WriteString("  This check does not read a database: whether an object of the file collides with one that\n")
	b.WriteString("  the API owns is known only when the server applies it.\n")
	return b.String()
}
