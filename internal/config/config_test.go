package config

import (
	"bytes"
	"encoding/base64"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/declarative"
)

// goodKey is 32 different bytes.
func goodKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i*7 + 3)
	}
	return k
}

var key = base64.StdEncoding.EncodeToString(goodKey())

func env(overrides map[string]string) func(string) string {
	m := map[string]string{
		"TUGRA_DATABASE_URL":   "postgres://localhost/tugra",
		"TUGRA_PUBLIC_URL":     "https://auth.example.com",
		"TUGRA_ENCRYPTION_KEY": key,
	}
	for k, v := range overrides {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestLoad(t *testing.T) {
	c, err := Load(env(map[string]string{"TUGRA_PUBLIC_URL": "https://example.com/auth/"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8080" || c.DatabaseURL != "postgres://localhost/tugra" || len(c.EncryptionKey) != 32 {
		t.Errorf("unexpected config: addr=%q db=%q keylen=%d", c.ListenAddr, c.DatabaseURL, len(c.EncryptionKey))
	}
	if c.PublicURL != "https://example.com/auth" {
		t.Errorf("PublicURL = %q, want the trailing slash removed", c.PublicURL)
	}
}

func TestLoadPanel(t *testing.T) {
	for value, want := range map[string]bool{"": true, "true": true, "1": true, "false": false, " FALSE ": false, "0": false} {
		c, err := Load(env(map[string]string{"TUGRA_PANEL_ENABLED": value}))
		if err != nil || c.Panel != want {
			t.Errorf("TUGRA_PANEL_ENABLED=%q: Panel = %v, err = %v, want %v", value, c.Panel, err, want)
		}
	}
	if _, err := Load(env(map[string]string{"TUGRA_PANEL_ENABLED": "off"})); err == nil || !strings.Contains(err.Error(), "TUGRA_PANEL_ENABLED") {
		t.Errorf("err = %v, want one that names the setting", err)
	}
}

func TestLoadListenAddr(t *testing.T) {
	c, err := Load(env(map[string]string{"TUGRA_LISTEN_ADDR": "127.0.0.1:9000"}))
	if err != nil || c.ListenAddr != "127.0.0.1:9000" {
		t.Fatalf("ListenAddr = %q, err = %v", c.ListenAddr, err)
	}
}

func TestLoadReportsEveryMissingSetting(t *testing.T) {
	_, err := Load(func(string) string { return "" })
	if err == nil {
		t.Fatal("want an error")
	}
	for _, name := range []string{"TUGRA_DATABASE_URL", "TUGRA_PUBLIC_URL", "TUGRA_ENCRYPTION_KEY"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error does not name %s: %v", name, err)
		}
	}
}

func TestLoadRejectsInvalidValues(t *testing.T) {
	short := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for name, c := range map[string]struct{ variable, value string }{
		"relative URL":   {"TUGRA_PUBLIC_URL", "auth.example.com"},
		"other scheme":   {"TUGRA_PUBLIC_URL", "ftp://auth.example.com"},
		"no host":        {"TUGRA_PUBLIC_URL", "https://"},
		"query":          {"TUGRA_PUBLIC_URL", "https://auth.example.com?a=1"},
		"fragment":       {"TUGRA_PUBLIC_URL", "https://auth.example.com#a"},
		"user info":      {"TUGRA_PUBLIC_URL", "https://user:pw@auth.example.com"},
		"key not base64": {"TUGRA_ENCRYPTION_KEY", "not-base64!"},
		"key wrong size": {"TUGRA_ENCRYPTION_KEY", short},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(env(map[string]string{c.variable: c.value}))
			if err == nil || !strings.Contains(err.Error(), c.variable) {
				t.Fatalf("err = %v, want one naming %s", err, c.variable)
			}
			if c.variable == "TUGRA_ENCRYPTION_KEY" && strings.Contains(err.Error(), c.value) {
				t.Errorf("error leaks the key: %v", err)
			}
		})
	}
}

func TestLoadInitialAdmin(t *testing.T) {
	c, err := Load(env(map[string]string{"TUGRA_ADMIN_EMAIL": "a@b.co", "TUGRA_ADMIN_USERNAME": "root", "TUGRA_ADMIN_PASSWORD": "pw"}))
	if err != nil || c.AdminEmail != "a@b.co" || c.AdminUsername != "root" || c.AdminPassword != "pw" {
		t.Fatalf("admin settings not read: %v", err)
	}
}

func TestLoadConfigPath(t *testing.T) {
	base := map[string]string{
		"TUGRA_DATABASE_URL": "postgres://localhost/tugra", "TUGRA_PUBLIC_URL": "https://id.example.com",
		"TUGRA_ENCRYPTION_KEY": key,
	}
	if c, err := Load(env(base)); err != nil || c.ConfigPath != "" {
		t.Errorf("%q %v", c.ConfigPath, err)
	}
	base["TUGRA_CONFIG"] = "/etc/tugra/tugra.yaml"
	if c, err := Load(env(base)); err != nil || c.ConfigPath != "/etc/tugra/tugra.yaml" {
		t.Errorf("%q %v", c.ConfigPath, err)
	}
}

func TestLoadTrustedProxies(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || len(c.TrustedProxies) != 0 {
		t.Fatalf("default: %v, %v", c.TrustedProxies, err)
	}
	c, err = Load(env(map[string]string{"TUGRA_TRUSTED_PROXIES": "10.0.0.0/8, 2001:db8::1"}))
	if err != nil || len(c.TrustedProxies) != 2 {
		t.Fatalf("list: %v, %v", c.TrustedProxies, err)
	}
	_, err = Load(env(map[string]string{"TUGRA_TRUSTED_PROXIES": "0.0.0.0/0"}))
	if err == nil || !strings.Contains(err.Error(), "TUGRA_TRUSTED_PROXIES") {
		t.Fatalf("want an error that names the setting, got %v", err)
	}
}

func TestLoadDecryptKeys(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || len(c.DecryptKeys) != 0 {
		t.Fatalf("DecryptKeys = %d, %v", len(c.DecryptKeys), err)
	}
	k1, k2 := goodKey(), goodKey()
	k1[0], k2[0] = 1, 2 // the first byte of these two is not in the others
	one, two := base64.StdEncoding.EncodeToString(k1), base64.StdEncoding.EncodeToString(k2)
	c, err = Load(env(map[string]string{"TUGRA_ENCRYPTION_DECRYPT_KEYS": " " + one + ", " + two + ",\n"}))
	if err != nil || len(c.DecryptKeys) != 2 || !bytes.Equal(c.DecryptKeys[0], k1) || !bytes.Equal(c.DecryptKeys[1], k2) {
		t.Fatalf("DecryptKeys = %d, %v", len(c.DecryptKeys), err)
	}
}

func TestLoadRejectsBadDecryptKeys(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	for _, bad := range []string{"not-base64-secret!", base64.StdEncoding.EncodeToString([]byte("too short secret"))} {
		_, err := Load(env(map[string]string{"TUGRA_ENCRYPTION_DECRYPT_KEYS": good + "," + bad}))
		if err == nil || !strings.Contains(err.Error(), "TUGRA_ENCRYPTION_DECRYPT_KEYS: key 2") {
			t.Fatalf("err = %v", err)
		}
		if strings.Contains(err.Error(), bad) || strings.Contains(err.Error(), good) {
			t.Fatal("the error holds a key")
		}
	}
}

func TestLoadAuditRetention(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || c.AuditRetention != 0 {
		t.Fatalf("default keeps events without limit: %v, %v", c.AuditRetention, err)
	}
	c, err = Load(env(map[string]string{"TUGRA_AUDIT_RETENTION_DAYS": " 365 "}))
	if err != nil || c.AuditRetention != 365*24*time.Hour {
		t.Fatalf("%v, %v", c.AuditRetention, err)
	}
	if c, err = Load(env(map[string]string{"TUGRA_AUDIT_RETENTION_DAYS": "30"})); err != nil || c.AuditRetention != 30*24*time.Hour {
		t.Fatalf("the shortest: %v, %v", c.AuditRetention, err)
	}
	for _, bad := range []string{"29", "0", "-5", "1", "90d", "1.5", "ninety", "36501", "99999999999999999999", "0x40"} {
		_, err := Load(env(map[string]string{"TUGRA_AUDIT_RETENTION_DAYS": bad}))
		if err == nil || !strings.Contains(err.Error(), "TUGRA_AUDIT_RETENTION_DAYS") {
			t.Errorf("%q: want an error that names the setting, got %v", bad, err)
		}
	}
}

func TestLoadRefusesWeakKeys(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString
	few := goodKey()
	for i := range few {
		few[i] = byte(i % 15) // 15 different values
	}
	sixteen := goodKey()
	for i := range sixteen {
		sixteen[i] = byte(i % 16) // exactly 16: accepted
	}
	for name, k := range map[string][]byte{
		"zeros":        make([]byte, 32),
		"one byte":     []byte(strings.Repeat("k", 32)),
		"two bytes":    []byte(strings.Repeat("ab", 16)),
		"15 different": few,
	} {
		_, err := Load(env(map[string]string{"TUGRA_ENCRYPTION_KEY": enc(k)}))
		if err == nil || !strings.Contains(err.Error(), "TUGRA_ENCRYPTION_KEY") || !strings.Contains(err.Error(), "too weak") {
			t.Errorf("%s: err = %v, want a weak key error", name, err)
		} else if strings.Contains(err.Error(), enc(k)) {
			t.Errorf("%s: the error shows the key", name)
		}
		// A weak key may still decrypt, so that an instance can move away from it.
		if _, err := Load(env(map[string]string{"TUGRA_ENCRYPTION_DECRYPT_KEYS": enc(k)})); err != nil {
			t.Errorf("%s as a decrypt key: %v", name, err)
		}
	}
	if _, err := Load(env(map[string]string{"TUGRA_ENCRYPTION_KEY": enc(sixteen)})); err != nil {
		t.Errorf("a key with 16 different bytes: %v", err)
	}
}

func TestOutbound(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil || c.Outbound.LoopbackHTTP() || c.OutboundAllowedHosts != 0 {
		t.Fatalf("default: %v %+v", err, c)
	}
	c, err = Load(env(map[string]string{
		"TUGRA_OUTBOUND_ALLOWED_HOSTS":       "idp.corp.example, ldap.corp.example:636,10.20.0.0/16",
		"TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP": "true",
	}))
	if err != nil || !c.Outbound.LoopbackHTTP() || c.OutboundAllowedHosts != 3 {
		t.Fatalf("set: %v %+v", err, c)
	}
	for name, v := range map[string]string{
		"TUGRA_OUTBOUND_ALLOWED_HOSTS":       "0.0.0.0/0,secret-host.example:x",
		"TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP": "maybe",
	} {
		_, err := Load(env(map[string]string{name: v}))
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "secret-host") {
			t.Errorf("%s=%q: %v", name, v, err)
		}
	}
}

func TestLDAPAllowPlain(t *testing.T) {
	if c, err := Load(env(nil)); err != nil || c.LDAPAllowPlain {
		t.Fatalf("default: %v", err)
	}
	if c, err := Load(env(map[string]string{"TUGRA_LDAP_ALLOW_PLAIN": "true"})); err != nil || !c.LDAPAllowPlain {
		t.Fatalf("true: %v", err)
	}
	if c, err := Load(env(map[string]string{"TUGRA_LDAP_ALLOW_PLAIN": "false"})); err != nil || c.LDAPAllowPlain {
		t.Fatalf("false: %v", err)
	}
	if _, err := Load(env(map[string]string{"TUGRA_LDAP_ALLOW_PLAIN": "maybe"})); err == nil || !strings.Contains(err.Error(), "TUGRA_LDAP_ALLOW_PLAIN") {
		t.Fatalf("maybe: %v", err)
	}
}

// The setting must not be reachable by a tenant administrator: not through the
// management API (the OpenAPI document lists every field), not through the
// panel (its sources), and not through the declarative file.
func TestOutboundCannotBeSetOutsideTheEnvironment(t *testing.T) {
	for _, path := range []string{"../../docs/openapi.json", "../../web/src"} {
		out, err := exec.Command("grep", "-rliE", "outbound[_-]?(allowed|allow)", path).CombinedOutput()
		if err == nil || len(out) != 0 {
			t.Errorf("%s mentions the outbound setting: %s", path, out)
		}
	}
	base := "version: 1\ntenants:\n  - id: acme\n    name: Acme\n"
	if _, err := declarative.Parse([]byte(base), declarative.Env{}); err != nil {
		t.Fatalf("the base document is not valid: %v", err)
	}
	for _, key := range []string{"outbound_allowed_hosts", "outboundAllowedHosts"} {
		doc := "version: 1\ntenants:\n  - id: acme\n    name: Acme\n    " + key + ": [\"10.0.0.0/8\"]\n"
		if _, err := declarative.Parse([]byte(doc), declarative.Env{}); err == nil {
			t.Errorf("the declarative file accepts %s", key)
		}
	}
}
