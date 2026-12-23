package idp

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The name of the variable that the fakeidp build reads. It is built at run
// time so that this test binary does not hold it as one constant either.
var fakeVar = strings.Join([]string{"TUGRA", "FAKEIDP", "URL"}, "_")

// A normal build must not contain the way to point the providers at another
// host. The same program built with -tags fakeidp must, which proves that the
// check looks at the right thing.
func TestFakeIDPIsNotInANormalBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two test binaries")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool")
	}
	build := func(tags string) []byte {
		out := filepath.Join(t.TempDir(), "idp.test")
		args := []string{"test", "-c", "-o", out}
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
		t.Errorf("a normal build contains %s", fakeVar)
	}
	if !bytes.Contains(build("fakeidp"), []byte(fakeVar)) {
		t.Errorf("a build with -tags fakeidp does not contain %s", fakeVar)
	}
}

func TestEndpointsAreFixedConstants(t *testing.T) {
	g, a := googleEndpoints, appleEndpoints
	if g.Authorization != "https://accounts.google.com/o/oauth2/v2/auth" || g.Token != "https://oauth2.googleapis.com/token" ||
		g.JWKS != "https://www.googleapis.com/oauth2/v3/certs" || g.Issuers[0] != "https://accounts.google.com" ||
		g.Issuers[1] != "accounts.google.com" || len(g.Issuers) != 2 {
		t.Errorf("google %+v", g)
	}
	if a.Authorization != "https://appleid.apple.com/auth/authorize" || a.Token != "https://appleid.apple.com/auth/token" ||
		a.JWKS != "https://appleid.apple.com/auth/keys" || len(a.Issuers) != 1 || a.Issuers[0] != "https://appleid.apple.com" {
		t.Errorf("apple %+v", a)
	}
	// Without the tag, Default uses them whatever the environment says.
	if fakeBuild {
		return
	}
	t.Setenv(fakeVar, "https://evil.example")
	p, _ := Default(nil).Provider("google")
	if got := p.AuthURL(AuthParams{ClientID: "c", RedirectURI: "https://x/cb", State: "s", Nonce: "n"}); !strings.HasPrefix(got, g.Authorization+"?") {
		t.Errorf("auth URL = %s", got)
	}
}
