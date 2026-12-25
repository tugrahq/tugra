package declarative_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
)

// secret returns a valid secret that is easy to find in output.
func secret(tag string) string { return "SECRET-" + tag + "-" + strings.Repeat("x", 32) }

func env(vars map[string]string, files map[string]string) declarative.Env {
	return declarative.Env{
		Lookup: func(name string) (string, bool) { v, ok := vars[name]; return v, ok },
		ReadFile: func(path string) ([]byte, error) {
			if c, ok := files[path]; ok {
				return []byte(c), nil
			}
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
		},
	}
}

func exampleEnv() declarative.Env {
	return env(
		map[string]string{"PROVISIONER_SECRET": secret("p"), "BACKEND_CLIENT_SECRET": secret("b"), "GRAFANA_CLIENT_SECRET": secret("g")},
		map[string]string{"/run/secrets/worker-client-new": secret("new") + "\n", "/run/secrets/worker-client-old": secret("old")},
	)
}

func TestTheExampleIsValid(t *testing.T) {
	data, err := os.ReadFile("../../examples/tugra.yaml")
	if err != nil {
		t.Fatal(err)
	}
	f, err := declarative.Parse(data, exampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	if f.Revision != 1 || len(f.System.Clients) != 1 || len(f.Tenants) != 1 {
		t.Fatalf("%+v", f)
	}
	acme := f.Tenants[0]
	if acme.ID != "acme" || acme.Name != "Acme Inc" || acme.Settings.RefreshIdle != 14*24*time.Hour || acme.Settings.RefreshMax != 90*24*time.Hour {
		t.Errorf("%+v", acme)
	}
	if len(acme.Permissions) != 3 || len(acme.Roles) != 3 || len(acme.Clients) != 4 {
		t.Fatalf("%+v", acme)
	}
	if r := acme.Roles[0]; r.ID != "accountant" || !slices.Equal(r.Permissions, []string{"invoice:read", "invoice:write"}) {
		t.Errorf("%+v", r)
	}
	backend, worker := acme.Clients[0], acme.Clients[1]
	if !backend.ManagementAPI || !slices.Equal(backend.Roles, []string{"user-manager"}) || backend.Secrets[0].Reveal() != secret("b") {
		t.Errorf("%+v", backend)
	}
	grafana, mobile := acme.Clients[2], acme.Clients[3]
	if len(grafana.Scopes) != 4 || len(grafana.RedirectURIs) != 1 ||
		!mobile.Public || !mobile.RequiresPKCE() || len(mobile.Secrets) != 0 {
		t.Errorf("%+v %+v", grafana, mobile)
	}
	// A file ends with a newline that is not part of the secret, and there are two while rotating.
	if len(worker.Secrets) != 2 || worker.Secrets[0].Reveal() != secret("new") || worker.Secrets[1].Reveal() != secret("old") || worker.Audience != "billing-api" {
		t.Errorf("%+v", worker)
	}
}

func TestSecretsDoNotShowWhenPrinted(t *testing.T) {
	data, _ := os.ReadFile("../../examples/tugra.yaml")
	f, err := declarative.Parse(data, exampleEnv())
	if err != nil {
		t.Fatal(err)
	}
	asJSON, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("file", "file", f, "secret", f.Tenants[0].Clients[0].Secrets[0])
	for name, out := range map[string]string{
		"%v": fmt.Sprintf("%v", f), "%+v": fmt.Sprintf("%+v", f), "%#v": fmt.Sprintf("%#v", f), "json": string(asJSON), "slog": logged.String(),
	} {
		if strings.Contains(out, "SECRET-") {
			t.Errorf("%s shows a secret: %.200s", name, out)
		}
	}
}

// valid is a file that the cases below change by one line.
const header = "version: 1\n"

func parse(t *testing.T, yaml string, e declarative.Env) (declarative.File, error) {
	t.Helper()
	return declarative.Parse([]byte(yaml), e)
}

func TestWrongFiles(t *testing.T) {
	good := secret("good")
	vars := map[string]string{"S": good, "EMPTY": ""}
	client := func(extra string) string {
		return header + "tenants:\n  - id: acme\n    clients:\n      - id: app\n        secret: ${S}\n        grants: [client_credentials]\n" + extra
	}
	// oidcClient is a public client with the authorization code grant, which sits after
	// the confidential one that client() starts with.
	oidcClient := func(extra string) string {
		return client("      - id: spa\n        public: true\n        grants: [authorization_code]\n") + extra
	}
	tenant := func(body string) string { return header + "tenants:\n  - id: acme\n" + indent(body) }
	cases := map[string]struct{ yaml, want string }{
		"no version":                    {"revision: 1\n", "version: is required"},
		"another version":               {"version: 2\n", "version: 2 is not supported"},
		"version text":                  {"version: one\n", "into int"},
		"negative revision":             {header + "revision: -1\n", "revision: must not be negative"},
		"unknown key":                   {header + "tenant: []\n", "field tenant not found"},
		"unknown key in tenant":         {tenant("colour: red\n"), "field colour not found"},
		"unknown key in client":         {client("        scope: x\n"), "field scope not found"},
		"duplicate key":                 {header + "revision: 1\nrevision: 2\n", "already defined"},
		"not a mapping":                 {"- a\n- b\n", "must be a YAML mapping"},
		"not yaml":                      {"version: [1\n", "not valid YAML"},
		"empty":                         {"", "must be a YAML mapping"},
		"system mfa value":              {header + "system:\n  settings: {mfa: sometimes}\n", "system.settings.mfa: mfa is off, optional or required"},
		"system ttl":                    {header + "system:\n  settings: {refresh_token_idle_ttl: 1s}\n", "system.settings"},
		"mfa value":                     {tenant("settings:\n  mfa: sometimes\n"), "settings.mfa: mfa is off, optional or required"},
		"mfa empty":                     {tenant("settings:\n  mfa: \"\"\n"), "settings.mfa: mfa is off, optional or required"},
		"mfa list":                      {tenant("settings:\n  mfa: [required]\n"), "into string"},
		"access token ttl":              {tenant("settings:\n  access_token_ttl: 10m\n"), `"access_token_ttl" is not supported`},
		"password min length":           {tenant("settings:\n  password_min_length: 12\n"), `"password_min_length" is not supported`},
		"redirect uri http":             {oidcClient("        redirect_uris: [http://a.example/cb]\n"), "uses http"},
		"redirect uris not a list":      {oidcClient("        redirect_uris: https://a.example/cb\n"), "cannot construct"},
		"scope unknown":                 {oidcClient("        scopes: [openid, admin]\n"), `unknown scope "admin"`},
		"settings without grant":        {client("        scopes: [openid]\n"), "need the authorization_code grant"},
		"login url alone":               {oidcClient("        login_url: https://l.example/\n"), "set together"},
		"login client public":           {oidcClient("") + "      - id: portal\n        secret: ${S}\n        grants: [authorization_code]\n        login_url: https://l.example/\n        login_client: spa\n", "must be confidential"},
		"login client itself":           {oidcClient("        login_url: https://l.example/\n        login_client: spa\n"), "not the id of another client"},
		"system client with settings":   {header + "system:\n  clients:\n    - id: a\n      secret: ${S}\n      grants: [authorization_code]\n      redirect_uris: [https://a.example/cb]\n", "no settings for OpenID Connect"},
		"unknown grant":                 {strings.Replace(client(""), "[client_credentials]", "[password]", 1), "unknown grant"},
		"tenant id system":              {header + "tenants:\n  - id: system\n", `"system" is reserved`},
		"tenant id upper case":          {header + "tenants:\n  - id: Acme\n", "invalid tenant id"},
		"tenant id missing":             {header + "tenants:\n  - name: x\n", "invalid tenant id"},
		"tenant twice":                  {header + "tenants:\n  - id: acme\n  - id: acme\n", "the id is used twice"},
		"role id":                       {tenant("roles:\n  - id: Bad Id\n"), "role id"},
		"role twice":                    {tenant("roles:\n  - id: a\n  - id: a\n"), "the id is used twice"},
		"unknown tugra permission":      {tenant("roles:\n  - id: a\n    permissions: [tugra:everything]\n"), "is not a Tugra permission"},
		"bad permission":                {tenant("roles:\n  - id: a\n    permissions: [Bad Name]\n"), "permission"},
		"permission twice in role":      {tenant("roles:\n  - id: a\n    permissions: [x:y, x:y]\n"), `the permission "x:y" is listed twice`},
		"permission twice":              {tenant("permissions: [x:y, x:y]\n"), "is listed twice"},
		"reserved permission":           {tenant("permissions: [tugra:users:read]\n"), "reserved"},
		"permission typo":               {tenant("permissions:\n  - name: x:y\n    adpot: true\n"), "adpot"},
		"role name control":             {tenant("roles:\n  - id: a\n    name: \"a\\nb\"\n"), "name"},
		"no secret":                     {strings.Replace(client(""), "        secret: ${S}\n", "", 1), "a client needs a secret"},
		"public with secret":            {strings.Replace(client(""), "grants: [client_credentials]", "grants: [refresh_token]\n        public: true", 1), "a public client has no secret"},
		"secret and secrets":            {client("        secrets:\n          - ${S}\n"), "not both"},
		"three secrets":                 {strings.Replace(client(""), "secret: ${S}", "secrets:\n          - ${S}\n          - ${S}x\n          - ${S}y", 1), "at most two secrets"},
		"two equal secrets":             {strings.Replace(client(""), "secret: ${S}", "secrets:\n          - ${S}\n          - ${S}", 1), "the two secrets are the same"},
		"short secret":                  {strings.Replace(client(""), "${S}", "short", 1), "a client secret needs"},
		"client id tugra":               {strings.Replace(client(""), "id: app", "id: tugra", 1), "tugra"},
		"client twice":                  {client("      - id: app\n        secret: ${S}\n        grants: []\n"), "the id is used twice"},
		"client role bad":               {client("        roles: [Bad Id]\n"), "role id"},
		"client role twice":             {client("        roles: [a, a]\n"), `the role "a" is listed twice`},
		"duration":                      {tenant("settings:\n  refresh_token_idle_ttl: soon\n"), "is not a duration"},
		"duration negative":             {tenant("settings:\n  refresh_token_idle_ttl: -5m\n"), "is not a duration"},
		"idle too short":                {tenant("settings:\n  refresh_token_idle_ttl: 30s\n"), "at least a minute"},
		"max too long":                  {tenant("settings:\n  refresh_token_max_ttl: 400d\n"), "at most 365 days"},
		"idle longer than max":          {tenant("settings:\n  refresh_token_idle_ttl: 30d\n  refresh_token_max_ttl: 20d\n"), "not shorter"},
		"sso idle too short":            {tenant("settings:\n  sso_session_idle_ttl: 30s\n"), "single sign-on idle lifetime is at least a minute"},
		"sso max shorter than idle":     {tenant("settings:\n  sso_session_idle_ttl: 9h\n  sso_session_max_ttl: 2h\n"), "single sign-on idle lifetime"},
		"logo is a URL":                 {tenant("settings:\n  logo: https://example.com/logo.png\n"), "logo is a data URI"},
		"page title too long":           {tenant("settings:\n  page_title: " + strings.Repeat("a", 101) + "\n"), "page_title is at most"},
		"metadata key empty":            {tenant("settings:\n  token_metadata_claims: ['']\n"), "a key of token_metadata_claims"},
		"metadata key twice":            {tenant("settings:\n  token_metadata_claims: [a, a]\n"), `lists "a" twice`},
		"metadata claims not a list":    {tenant("settings:\n  token_metadata_claims: department\n"), "cannot construct"},
		"invitation lifetime too short": {tenant("settings:\n  invitation_ttl: 1m\n"), "5 minutes to 30 days"},
		"invitation lifetime too long":  {tenant("settings:\n  invitation_ttl: 31d\n"), "5 minutes to 30 days"},
		"sso duration":                  {tenant("settings:\n  sso_session_max_ttl: soon\n"), "is not a duration"},
		"max shorter than default idle": {tenant("settings:\n  refresh_token_max_ttl: 5d\n"), "not shorter"},
		"missing variable":              {strings.Replace(client(""), "${S}", "${NOPE}", 1), "the environment variable NOPE is not set or empty"},
		"empty variable":                {strings.Replace(client(""), "${S}", "${EMPTY}", 1), "the environment variable EMPTY is not set or empty"},
		"missing file":                  {strings.Replace(client(""), "${S}", "${file:/nope}", 1), `cannot read the file "/nope"`},
		"unclosed reference":            {strings.Replace(client(""), "${S}", "${S", 1), `a "${" without a closing`},
		"bad reference":                 {strings.Replace(client(""), "${S}", "${a-b}", 1), "is not a reference"},
		"empty reference":               {strings.Replace(client(""), "${S}", "${}", 1), "is not a reference"},
	}
	for name, c := range cases {
		_, err := parse(t, c.yaml, env(vars, nil))
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q does not contain %q", name, err, c.want)
		}
		if strings.Contains(err.Error(), good) {
			t.Errorf("%s: the error shows a secret: %v", name, err)
		}
	}
}

func indent(s string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		if line != "" {
			b.WriteString("    " + line)
		}
	}
	return "  " + strings.TrimPrefix(b.String(), "  ")
}

func TestEveryProblemIsReportedAtOnce(t *testing.T) {
	_, err := parse(t, header+"tenants:\n  - id: Bad\n  - id: system\n  - id: acme\n    roles:\n      - id: Bad Id\n    clients:\n      - id: app\n        grants: []\n", env(nil, nil))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"tenants[0] (Bad)", "tenants[1] (system)", "roles[0] (Bad Id)", "a client needs a secret"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing from:\n%v", want, err)
		}
	}
	// A big mess is cut off.
	var b strings.Builder
	b.WriteString(header + "tenants:\n")
	for range 200 {
		b.WriteString("  - id: Bad\n")
	}
	_, err = parse(t, b.String(), env(nil, nil))
	if err == nil || !strings.Contains(err.Error(), "and ") || strings.Count(err.Error(), "\n") > 60 {
		t.Errorf("%v", err)
	}
}

func TestReferences(t *testing.T) {
	long := strings.Repeat("v", 40)
	vars := map[string]string{
		"A": long, "NUMBER": strings.Repeat("7", 40), "BOOL": "true", "NULL": "null",
		"TRICKY": "x: y # z\n- {a: [b]} &anchor !!tag", "NEWLINE": "line\nrevision: 99\n", "NESTED": "${A}",
	}
	files := map[string]string{"/f": long + "\r\n", "/two": long + "\n\n"}
	secretOf := func(value string) (string, error) {
		f, err := parse(t, header+"system:\n  clients:\n    - id: app\n      secret: "+value+"\n      grants: []\n", env(vars, files))
		if err != nil {
			return "", err
		}
		return f.System.Clients[0].Secrets[0].Reveal(), nil
	}
	for ref, want := range map[string]string{
		"${A}":               long,
		"prefix-${A}-suffix": "prefix-" + long + "-suffix",
		"${A}${A}":           long + long,
		"${file:/f}":         long,
		"${NUMBER}":          vars["NUMBER"], // text, not a number
		"${BOOL}${A}":        "true" + long,
		"${NESTED}${A}":      "${A}" + long, // a value is never read as a reference
		"$${A}${A}":          "${A}" + long,
		"'${A}'":             long,
		`"${A}"`:             long,
		"${TRICKY}${A}":      vars["TRICKY"] + long,
		"${NEWLINE}${A}":     vars["NEWLINE"] + long,
		"${NULL}${A}":        "null" + long,
	} {
		got, err := secretOf(ref)
		if err != nil || got != want {
			t.Errorf("%s: got %q (%v), want %q", ref, got, err, want)
		}
	}
	// A value can not add keys to the file.
	f, err := parse(t, header+"system:\n  clients:\n    - id: app\n      secret: ${NEWLINE}${A}\n      grants: []\n", env(vars, nil))
	if err != nil || f.Revision != 0 {
		t.Errorf("%+v %v", f, err)
	}
	// Only the last newline of a file goes.
	if got, _ := secretOf("${file:/two}"); got != long+"\n" {
		t.Errorf("two newlines: %q", got)
	}
}

func TestSettingsDefaultsAndUnits(t *testing.T) {
	with := func(change func(*directory.Settings)) directory.Settings {
		s := directory.DefaultSettings
		change(&s)
		return s
	}
	for yaml, want := range map[string]directory.Settings{
		"":               directory.DefaultSettings,
		"settings: {}\n": directory.DefaultSettings,
		"settings: {refresh_token_idle_ttl: 1h}\n": with(func(s *directory.Settings) { s.RefreshIdle = time.Hour }),
		"settings: {refresh_token_max_ttl: 30d}\n": with(func(s *directory.Settings) { s.RefreshMax = 30 * 24 * time.Hour }),
		"settings: {refresh_token_idle_ttl: 90m, refresh_token_max_ttl: 365d}\n": with(func(s *directory.Settings) {
			s.RefreshIdle, s.RefreshMax = 90*time.Minute, 365*24*time.Hour
		}),
		"settings: {sso_session_idle_ttl: 30m, sso_session_max_ttl: 12h}\n": with(func(s *directory.Settings) {
			s.SSOIdle, s.SSOMax = 30*time.Minute, 12*time.Hour
		}),
		"settings: {invitation_ttl: 2d}\n":       with(func(s *directory.Settings) { s.InvitationTTL = 48 * time.Hour }),
		"settings: {sso_session_max_ttl: 48h}\n": with(func(s *directory.Settings) { s.SSOMax = 48 * time.Hour }),
		"settings: {token_metadata_claims: [department, team]}\n": with(func(s *directory.Settings) {
			s.TokenMetadataClaims = []string{"department", "team"}
		}),
		"settings: {token_metadata_claims: []}\n":           directory.DefaultSettings,
		"settings: {security_notices: off}\n":               with(func(s *directory.Settings) { s.SecurityNotices = directory.NoticesOff }),
		"settings: {security_notices: on}\n":                directory.DefaultSettings,
		"settings: {account_page: off}\n":                   with(func(s *directory.Settings) { s.AccountPage = directory.AccountPageOff }),
		"settings: {account_page: on}\n":                    directory.DefaultSettings,
		"settings: {suspicious_sign_in: notify}\n":          with(func(s *directory.Settings) { s.SuspiciousSignIn = directory.SuspiciousNotify }),
		"settings: {suspicious_sign_in: step_up}\n":         with(func(s *directory.Settings) { s.SuspiciousSignIn = directory.SuspiciousStepUp }),
		"settings: {suspicious_sign_in: off}\n":             directory.DefaultSettings,
		"settings: {token_claims: roles_only}\n":            with(func(s *directory.Settings) { s.TokenClaims = directory.TokenClaimsRolesOnly }),
		"settings: {token_claims: roles_and_permissions}\n": directory.DefaultSettings,
		"settings: {page_title: Acme Inc, logo: '" + logo + "'}\n": with(func(s *directory.Settings) {
			s.PageTitle, s.Logo = "Acme Inc", logo
		}),
	} {
		f, err := parse(t, header+"tenants:\n  - id: acme\n    "+yaml, env(nil, nil))
		if err != nil || !reflect.DeepEqual(f.Tenants[0].Settings, want) {
			t.Errorf("%q: %+v %v", yaml, f.Tenants, err)
		}
	}
}

func TestSecurityNoticesNeedOnOrOff(t *testing.T) {
	for _, bad := range []string{"maybe", "true", "''", "1"} {
		_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {security_notices: "+bad+"}\n", env(nil, nil))
		if err == nil || !strings.Contains(err.Error(), "security_notices") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestAccountPageNeedsOnOrOff(t *testing.T) {
	for _, bad := range []string{"maybe", "true", "''", "1"} {
		_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {account_page: "+bad+"}\n", env(nil, nil))
		if err == nil || !strings.Contains(err.Error(), "account_page") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestTokenClaimsNeedAKnownValue(t *testing.T) {
	for _, bad := range []string{"maybe", "roles", "on", "''"} {
		_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {token_claims: "+bad+"}\n", env(nil, nil))
		if err == nil || !strings.Contains(err.Error(), "token_claims") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestPermissionsAsNamesOrMappings(t *testing.T) {
	f, err := parse(t, header+"tenants:\n  - id: acme\n    adopt: true\n    permissions:\n      - a:b\n      - {name: c:d, adopt: true}\n", env(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := f.Tenants[0]
	if !got.Adopt || got.Permissions[0] != (declarative.Permission{Name: "a:b"}) || got.Permissions[1] != (declarative.Permission{Name: "c:d", Adopt: true}) {
		t.Errorf("%+v", got)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tugra.yaml")
	if err := os.WriteFile(path, []byte(header+"revision: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := declarative.Load(path, declarative.Env{})
	if err != nil || f.Revision != 7 {
		t.Fatalf("%+v %v", f, err)
	}
	// The real environment and files are used by default.
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte(secret("file")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TUGRA_TEST_SECRET", secret("env"))
	body := header + "system:\n  clients:\n    - id: a\n      secret: ${TUGRA_TEST_SECRET}\n      grants: []\n    - id: b\n      secret: ${file:" + secretFile + "}\n      grants: []\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err = declarative.Load(path, declarative.Env{})
	if err != nil || f.System.Clients[0].Secrets[0].Reveal() != secret("env") || f.System.Clients[1].Secrets[0].Reveal() != secret("file") {
		t.Fatalf("%+v %v", f, err)
	}

	for name, run := range map[string]func() error{
		"missing file": func() error {
			_, err := declarative.Load(filepath.Join(dir, "nope.yaml"), declarative.Env{})
			return err
		},
		"directory": func() error { _, err := declarative.Load(dir, declarative.Env{}); return err },
		"too large": func() error {
			big := filepath.Join(dir, "big.yaml")
			if err := os.WriteFile(big, bytes.Repeat([]byte("# x\n"), 400<<10), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := declarative.Load(big, declarative.Env{})
			return err
		},
		"secret file too large": func() error {
			big := filepath.Join(dir, "bigsecret")
			if err := os.WriteFile(big, bytes.Repeat([]byte("x"), 100<<10), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := declarative.Parse([]byte(header+"system:\n  clients:\n    - id: a\n      secret: ${file:"+big+"}\n      grants: []\n"), declarative.Env{})
			return err
		},
	} {
		if err := run(); err == nil {
			t.Errorf("%s: no error", name)
		} else if errors.Is(err, os.ErrNotExist) && false {
			t.Error("unreachable")
		}
	}
}

const openidFile = header + `tenants:
  - id: acme
    clients:
      - id: backend
        secret: ${S}
        grants: [client_credentials]
      - id: spa
        public: true
        grants: [authorization_code, refresh_token]
        redirect_uris: [https://b.example/cb, http://127.0.0.1/cb, https://b.example/cb]
        post_logout_redirect_uris: [https://b.example/]
        scopes: [profile, openid, offline_access]
      - id: portal
        secret: ${S}x
        grants: [authorization_code]
        login_url: https://login.example/start
        login_client: backend
`

func TestOpenIDSettings(t *testing.T) {
	f, err := parse(t, openidFile, env(map[string]string{"S": secret("s")}, nil))
	if err != nil {
		t.Fatal(err)
	}
	clients := f.Tenants[0].Clients
	spa := clients[1]
	if len(clients) != 3 || !spa.Public || len(spa.RedirectURIs) != 3 || spa.PostLogoutRedirectURIs[0] != "https://b.example/" ||
		len(spa.Scopes) != 3 || clients[2].LoginURL != "https://login.example/start" || clients[2].LoginClient != "backend" {
		t.Errorf("%+v", clients)
	}
}

// The file and the API follow the same rules, because both call the same check.
func TestFileAndAPIAgreeOnOpenIDSettings(t *testing.T) {
	for name, c := range map[string]struct {
		yaml   string
		client directory.Client
		ok     bool
	}{
		"valid": {"redirect_uris: [https://a.example/cb]\n        scopes: [openid]",
			directory.Client{RedirectURIs: []string{"https://a.example/cb"}, Scopes: []string{"openid"}}, true},
		"loopback with a port": {"redirect_uris: [http://127.0.0.1:8080/cb]", directory.Client{RedirectURIs: []string{"http://127.0.0.1:8080/cb"}}, true},
		"plain http":           {"redirect_uris: [http://a.example/cb]", directory.Client{RedirectURIs: []string{"http://a.example/cb"}}, false},
		"fragment":             {"post_logout_redirect_uris: ['https://a.example/#x']", directory.Client{PostLogoutRedirectURIs: []string{"https://a.example/#x"}}, false},
		"wildcard":             {"redirect_uris: ['https://*.a.example/']", directory.Client{RedirectURIs: []string{"https://*.a.example/"}}, false},
		"scope without openid": {"scopes: [email]", directory.Client{Scopes: []string{"email"}}, false},
		"offline_access":       {"scopes: [openid, offline_access]", directory.Client{Scopes: []string{"openid", "offline_access"}}, false},
		"login_url alone":      {"login_url: https://l.example/", directory.Client{LoginURL: "https://l.example/"}, false},
	} {
		yaml := header + "tenants:\n  - id: acme\n    clients:\n      - id: spa\n        public: true\n        grants: [authorization_code]\n        " + c.yaml + "\n"
		_, err := parse(t, yaml, env(nil, nil))
		c.client.ID, c.client.Public, c.client.Grants = "spa", true, []string{directory.GrantAuthorizationCode}
		apiErr := c.client.ValidateIn("acme")
		if (err == nil) != c.ok || (apiErr == nil) != c.ok {
			t.Errorf("%s: file %v, API %v, want ok=%v", name, err, apiErr, c.ok)
		}
	}
}

func TestMFAPolicyInTheFile(t *testing.T) {
	file, err := parse(t, header+"system:\n  settings:\n    mfa: required\ntenants:\n  - id: acme\n    settings:\n      mfa: optional\n  - id: globex\n    settings:\n      sso_session_idle_ttl: 1h\n  - id: initech\n", declarative.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if !file.System.SettingsDefined || file.System.Settings.MFA != directory.MFARequired {
		t.Errorf("system %+v", file.System)
	}
	want := map[string]directory.MFAPolicy{"acme": directory.MFAOptional, "globex": directory.MFAOff, "initech": directory.MFAOff}
	for _, tenant := range file.Tenants {
		if tenant.Settings.MFA != want[tenant.ID] {
			t.Errorf("%s: %q", tenant.ID, tenant.Settings.MFA)
		}
	}
	// Without a block the system realm is not defined, so the file does not own it.
	if file, err := parse(t, header+"system:\n  clients: []\n", declarative.Env{}); err != nil || file.System.SettingsDefined {
		t.Errorf("%+v %v", file.System, err)
	}
}

// The YAML decoder quotes the start of a value in a type error. A value that a
// reference resolved to must not show, not even its first characters.
func TestTypeErrorsDoNotQuoteValues(t *testing.T) {
	const value = "TOPSECRETVALUE-123456789"
	for name, data := range map[string]string{
		"version":      "version: ${S}\n",
		"redirect":     "version: 1\ntenants:\n  - id: a\n    clients:\n      - id: c\n        redirect_uris: ${S}\n",
		"literal text": "version: " + value + "\n",
	} {
		_, err := declarative.Parse([]byte(data), declarative.Env{Lookup: func(string) (string, bool) { return value, true }})
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if name != "literal text" && strings.Contains(err.Error(), value[:7]) {
			t.Errorf("%s: the error shows the start of a value: %v", name, err)
		}
		if !strings.Contains(err.Error(), "cannot construct") {
			t.Errorf("%s: the error lost its reason: %v", name, err)
		}
	}
}

func TestPersonalTokenSettingsNeedKnownValues(t *testing.T) {
	for key, bad := range map[string][]string{
		"personal_access_tokens":                {"maybe", "yes", "''"},
		"personal_access_token_password_change": {"ignore", "on", "''"},
		"personal_access_token_max_days":        {"3651", "-1"},
	} {
		for _, v := range bad {
			_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {"+key+": "+v+"}\n", env(nil, nil))
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("%s %s: %v", key, v, err)
			}
		}
	}
	// The system realm has none.
	if _, err := parse(t, header+"system:\n  settings: {personal_access_tokens: on}\n", env(nil, nil)); err == nil || !strings.Contains(err.Error(), "personal_access_tokens") {
		t.Errorf("system realm: %v", err)
	}
	f, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {personal_access_tokens: on, personal_access_token_max_days: 0}\n", env(nil, nil))
	if err != nil || f.Tenants[0].Settings.PersonalTokens != directory.PersonalTokensOn || *f.Tenants[0].Settings.PersonalTokenMaxDays != 0 {
		t.Errorf("%v", err)
	}
}

func TestSuspiciousSignInNeedsAKnownValue(t *testing.T) {
	for _, bad := range []string{"maybe", "true", "''", "ON"} {
		_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {suspicious_sign_in: "+bad+"}\n", env(nil, nil))
		if err == nil || !strings.Contains(err.Error(), "suspicious_sign_in") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestSCIMEmailVerifiedNeedsAKnownValue(t *testing.T) {
	for _, v := range []string{"maybe", "true", "''"} {
		_, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {scim_email_verified: "+v+"}\n", env(nil, nil))
		if err == nil || !strings.Contains(err.Error(), "scim_email_verified") {
			t.Errorf("%s: %v", v, err)
		}
	}
	f, err := parse(t, header+"tenants:\n  - id: acme\n    settings: {scim_email_verified: on}\n", env(nil, nil))
	if err != nil || f.Tenants[0].Settings.SCIMEmailVerified != directory.SCIMEmailVerifiedOn {
		t.Errorf("%+v %v", f, err)
	}
}
