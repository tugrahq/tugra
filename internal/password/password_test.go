package password

import (
	"strings"
	"testing"
)

func TestHashAndVerify(t *testing.T) {
	h := Hash("correct horse battery")
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash = %q", h)
	}
	if h == Hash("correct horse battery") {
		t.Error("two hashes of one password are equal, so there is no salt")
	}
	if !Verify(h, "correct horse battery") {
		t.Error("right password rejected")
	}
	for name, c := range map[string]struct{ hash, password string }{
		"wrong password": {h, "correct horse batterY"},
		"empty hash":     {"", ""},
		"garbage":        {"$argon2id$v=19$m=x$a$b", "p"},
		"empty key":      {h[:strings.LastIndex(h, "$")+1], "correct horse battery"},
		"zero cost":      {"$argon2id$v=19$m=19456,t=0,p=0$c2FsdHNhbHQ$aGFzaA", "p"},
	} {
		if Verify(c.hash, c.password) {
			t.Errorf("%s accepted", name)
		}
	}
}
