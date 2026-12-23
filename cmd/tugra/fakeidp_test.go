package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The release program must not contain the way to point Google and Apple at
// another host. The name is built at run time so that this test binary does not
// hold it either.
var fakeVar = strings.Join([]string{"TUGRA", "FAKEIDP", "URL"}, "_")

// TestFakeIDPIsNotInTheProgram builds the program as a release is built, and
// with -tags fakeidp, which proves that the check looks at the right thing.
func TestFakeIDPIsNotInTheProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two programs")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool")
	}
	build := func(tags string) []byte {
		out := filepath.Join(t.TempDir(), "tugra")
		args := []string{"build", "-o", out}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		cmd := exec.Command(goBin, append(args, ".")...)
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, msg)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if bytes.Contains(build(""), []byte(fakeVar)) {
		t.Errorf("the program contains %s", fakeVar)
	}
	if !bytes.Contains(build("fakeidp"), []byte(fakeVar)) {
		t.Errorf("the program built with -tags fakeidp does not contain %s", fakeVar)
	}
}
