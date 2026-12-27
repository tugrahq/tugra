package main

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/totp"
)

// key returns a key of 32 different bytes, another one for each fill.
func key(fill byte) []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)*7 + fill*31
	}
	return k
}

func b64(fill byte) string { return base64.StdEncoding.EncodeToString(key(fill)) }

// A database that holds one value of every kind that needs the key, all under
// the key 1.
func seedSecrets(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	url := dbtest.New(t)
	pool, err := db.Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New(key(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	user, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{
		Profile: directory.Profile{Username: "ada", Email: "ada@example.com"}, Password: "correct horse battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewStore(pool, box).Signing(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	smtp := mail.NewStore(pool, box)
	if err := smtp.Put(ctx, directory.SystemTenant, mail.Settings{Host: "smtp.example.com", Username: "mailer", Password: "a password", From: "no-reply@example.com"}, true); err != nil {
		t.Fatal(err)
	}
	if err := idpstore.NewStore(pool, box).Put(ctx, "acme", idpstore.Config{Provider: "google", ClientID: "id.apps.example", ClientSecret: []byte("a client secret")}); err != nil {
		t.Fatal(err)
	}
	if err := ldapauth.NewStore(pool, box, func(string) error { return nil }).Put(ctx, "acme", ldapauth.Settings{
		URL: "ldaps://ldap.example.com", BindDN: "cn=svc,dc=example,dc=com", BindPassword: "a bind password",
		UserBase: "ou=people,dc=example,dc=com", UserFilter: "(mail={login})",
	}.Normalized()); err != nil {
		t.Fatal(err)
	}
	factors := totp.NewStore(pool, box, ratelimit.New(pool, box.Derive("ratelimit")), discard)
	if _, err := factors.Enroll(ctx, "acme", user.ID, "Acme", "ada"); err != nil {
		t.Fatal(err)
	}
	queue := mail.NewQueue(mail.QueueOptions{Pool: pool, Store: smtp, Box: box, PublicURL: "http://localhost:8080", Logger: discard})
	err = queue.Enqueue(ctx, mail.Email{
		Tenant: "acme", User: user.ID, Kind: "test", TTL: time.Hour,
		Content: mail.Content{Subject: i18n.M("mail.test.subject"), Paragraphs: []i18n.Msg{i18n.M("mail.test.body")}, Action: i18n.M("mail.reset.action"), Path: "/hello"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return url
}

func TestRunRefusesAKeyThatDoesNotFitTheDatabase(t *testing.T) {
	url := seedSecrets(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	_ = l.Close()
	env := func(key, decrypt string) map[string]string {
		return map[string]string{
			"TUGRA_DATABASE_URL": url, "TUGRA_PUBLIC_URL": "http://localhost:8080", "TUGRA_LISTEN_ADDR": address,
			"TUGRA_ENCRYPTION_KEY": key, "TUGRA_ENCRYPTION_DECRYPT_KEYS": decrypt,
			"TUGRA_ADMIN_USERNAME": "first", "TUGRA_ADMIN_PASSWORD": "correct horse battery",
		}
	}

	// A wrong key stops the start, names every kind of secret that is lost, and
	// has changed nothing: no administrator was made.
	err = runWith(context.Background(), env(b64(2), ""))
	if err == nil {
		t.Fatal("the start went on with a key that reads nothing")
	}
	for _, want := range []string{"signing keys: 1", "TOTP secrets: 1", "SMTP passwords: 1", "queued emails: 1", "identity provider secrets: 1", "LDAP bind passwords: 1", "TUGRA_ENCRYPTION_DECRYPT_KEYS", "backup-and-restore.md"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the message lacks %q: %v", want, err)
		}
	}
	for _, secret := range []string{"a password", b64(1), b64(2)} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the message shows a secret: %v", err)
		}
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var admins int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM users WHERE tenant_id = 'system'").Scan(&admins); err != nil || admins != 0 {
		t.Fatalf("administrators = %d, %v: the check came after a write", admins, err)
	}

	// The old key as a decrypt-only key is enough, the rotation state.
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runWith(runCtx, env(b64(2), b64(1))) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if c, err := net.DialTimeout("tcp", address, 100*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		select {
		case err := <-done:
			t.Fatalf("stopped with the old key configured: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("never listened")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
}

func TestCheckEncryptionKeysEveryStore(t *testing.T) {
	ctx := context.Background()
	url := seedSecrets(t)
	pool, err := db.Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for name, c := range map[string]struct {
		key  byte
		more []byte
		want string // empty: it passes
	}{
		"the key of the data":         {1, nil, ""},
		"another key and the old one": {2, key(1), ""},
		"another key":                 {2, nil, "signing keys: 1, SMTP passwords: 1, queued emails: 1, TOTP secrets: 1, identity provider secrets: 1, LDAP bind passwords: 1"},
	} {
		t.Run(name, func(t *testing.T) {
			var decrypt [][]byte
			if c.more != nil {
				decrypt = append(decrypt, c.more)
			}
			box, err := encrypt.New(key(c.key), decrypt...)
			if err != nil {
				t.Fatal(err)
			}
			smtp := mail.NewStore(pool, box)
			stores := []secretStore{
				keys.NewStore(pool, box), smtp,
				mail.NewQueue(mail.QueueOptions{Pool: pool, Store: smtp, Box: box, PublicURL: "http://localhost:8080", Logger: discard}),
				totp.NewStore(pool, box, ratelimit.New(pool, box.Derive("ratelimit")), discard),
				idpstore.NewStore(pool, box),
				ldapauth.NewStore(pool, box, func(string) error { return nil }),
			}
			err = checkEncryptionKeys(ctx, stores...)
			if c.want == "" && err != nil {
				t.Fatal(err)
			}
			if c.want != "" && (err == nil || !strings.Contains(err.Error(), "("+c.want+")")) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	// A database that cannot be asked is an error, not a pass.
	closed, err := db.Open(ctx, url, discard)
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	box, err := encrypt.New(key(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkEncryptionKeys(ctx, keys.NewStore(closed, box)); err == nil {
		t.Error("a closed pool passed the check")
	}
}

// Every column that holds bytes is listed here with what it holds. A new one
// fails the test, so that nobody adds a secret that the key check, the
// re-encryption and the restore test (scripts/restore-test.sh) do not know.
func TestEveryBinaryColumnIsAccountedFor(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	const (
		encrypted = "encrypted with the encryption key, and in the key check"
		short     = "encrypted with the encryption key, for a few seconds only, so not in the key check"
		plain     = "no secret that needs the key: a hash, a public value or data of the flow"
	)
	known := map[string]string{
		"signing_keys.private_key":         encrypted,
		"totp_factors.secret":              encrypted,
		"smtp_settings.password":           encrypted,
		"identity_providers.client_secret": encrypted,
		"identity_providers.apple_key":     encrypted,
		"ldap_settings.bind_password":      encrypted,
		"saml_signing_keys.private_key":    encrypted,
		"saml_signing_keys.certificate":    plain,
		"email_queue.payload":              encrypted,
		"sms_settings.secret":              encrypted,
		"sms_queue.payload":                encrypted,
		"refresh_tokens.successor_sealed":  short,
		"signing_keys.public_key":          plain,
		"rate_limits.key":                  plain, // a keyed hash that the current key makes
		// Keyed hashes that the current key makes. They live ten minutes; a key
		// that changed in that time only makes the open codes useless.
		"mfa_enrolment_codes.code_hash":  plain,
		"phone_codes.code_hash":          plain,
		"mfa_enrolment_codes.proved_for": plain,
		// Keyed hashes that the encryption key makes (HMAC-SHA-256, with a key
		// derived from each configured key). They are checked under every
		// configured key, so a rotation keeps them working, and a key that is
		// dropped makes the codes made under it useless: users make new ones.
		"mfa_recovery_codes.code_hash": plain,
		"passkeys.credential_id":       plain,
		"login_requests.data":          plain,
		"one_time_tokens.data":         plain,
		"sso_sessions.token_hash":      plain,
		"panel_sessions.token_hash":    plain,
		"refresh_tokens.hash":          plain,
		"login_requests.id_hash":       plain,
		"authorization_codes.hash":     plain,
		"client_secrets.hash":          plain,
		"config_objects.digest":        plain,
		"one_time_tokens.hash":         plain,
		// A plain SHA-256 of a browser family label, a guess at a coarse
		// category and no secret. It is not a credential.
		"sign_in_contexts.agent": plain,
		// A plain SHA-256 of a random 256-bit secret: no key is involved.
		"personal_access_tokens.secret_hash": plain,
		// A plain SHA-256 of the issuer and the id of a public assertion: no key.
		"saml_assertions.assertion_hash": plain,
	}
	rows, err := pool.Query(ctx, `SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND data_type = 'bytea' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var column string
		if err := rows.Scan(&column); err != nil {
			t.Fatal(err)
		}
		seen[column] = true
		if _, ok := known[column]; !ok {
			t.Errorf("%s is a new column of bytes: say in this test whether it is a secret that needs the key (then add it to the key check, the re-encryption and scripts/restore-test.sh) or not", column)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for column := range known {
		if !seen[column] {
			t.Errorf("%s is listed but is not a column of bytes any more", column)
		}
	}
}

// testKey is a valid encryption key for the tests that start the server.
func testKey() string { return b64(9) }
