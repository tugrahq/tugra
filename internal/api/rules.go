package api

import (
	"slices"
	"strings"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/sms"
)

// The value rules of the description. A field names its rule in the tag
// `rule:"..."` (and `item:"..."` for the entries of a list). The numbers and
// the patterns are the ones that the checks of the packages use, exported by
// them, so that the document says what the code does (rules_test.go compares
// the two).
//
// The patterns are written in the subset that ECMA 262 (JSON Schema) and RE2
// (Go) read the same way. Where the code accepts more than a pattern can say
// (unicode in a username, a uri with an http loopback host), the rule shows the
// part that is always accepted and the description of the field says so: a
// generated value or a client that follows the rule is never refused.
const (
	// asciiPrint is every printable ASCII character but the space.
	asciiPrint = `\x21-\x7e`
	// usernamePattern is the ASCII part of a username: no @ and no space.
	usernamePattern = `^[\x21-\x3f\x41-\x7e]+$`
	// audiencePattern is an audience without space or control characters.
	audiencePattern = `^[` + asciiPrint + `]*$`
	// uriPattern is the https form of a redirect URI, which is what most
	// clients use: a host name, a port from 1 to 9999, a path of safe
	// characters. An http URI for localhost, 127.0.0.1 or [::1] is accepted too.
	uriPattern = `^https://[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?){0,3}(:[1-9][0-9]{0,3})?(/[A-Za-z0-9._~/-]{0,200})?$`
)

// pemPattern is text for a PEM file: printable ASCII and line breaks.
const pemPattern = `^[\x09\x0a\x0d\x20-\x7e]*$`

// logoPattern is a data URI of a PNG or JPEG image, or nothing. That the bytes
// are an image of the right size is checked by the server only.
const logoPattern = `^(data:image/(png|jpeg);base64,[A-Za-z0-9+/]+={0,2})?$`

// permissionAlphabet is what a permission name is made of, as the characters
// of a class (directory.PermissionPattern).
const permissionAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789_.:-"

// withoutPrefix is a pattern for text of the alphabet that does not start with
// prefix (RE2 and ECMA 262 both lack a way to say "not" for a word, other than
// a look-ahead that RE2 does not have). Length is limited elsewhere.
func withoutPrefix(alphabet, prefix string) string {
	class := func(without byte) string {
		var b strings.Builder
		b.WriteString("[")
		for i := 0; i < len(alphabet); i++ {
			c := alphabet[i]
			if c == without || c == '-' {
				continue
			}
			j := i
			for j+1 < len(alphabet) && alphabet[j+1] == c+byte(j+1-i) && alphabet[j+1] != without && alphabet[j+1] != '-' {
				j++
			}
			if j > i+1 {
				b.WriteString(string(c) + "-" + string(alphabet[j]))
			} else {
				b.WriteString(string(alphabet[i : j+1]))
			}
			i = j
		}
		if without != '-' && strings.Contains(alphabet, "-") {
			b.WriteString("-")
		}
		b.WriteString("]")
		return b.String()
	}
	all := class(0)
	var alternatives []string
	for i := 0; i < len(prefix); i++ {
		if i > 0 {
			alternatives = append(alternatives, regexpQuote(prefix[:i])) // a proper prefix is the whole text
		}
		alternatives = append(alternatives, regexpQuote(prefix[:i])+class(prefix[i])+all+"*")
	}
	return "^(" + strings.Join(alternatives, "|") + ")$"
}

// permissionPattern is the pattern of a permission name: withoutPrefix, and not "." or "..", which
// directory.ValidatePermission refuses (a path cannot carry a dot segment). The first alternative
// of the pattern, the names that do not start with t, is the one that allowed them.
func permissionPattern() string {
	base := withoutPrefix(permissionAlphabet, directory.ManagementPrefix)
	const from, to = "^([a-su-z0-9_.:-][a-z0-9_.:-]*|", `^([a-su-z0-9_:-][a-z0-9_.:-]*|\.[a-z0-9_:-][a-z0-9_.:-]*|\.\.[a-z0-9_.:-]+|`
	if !strings.HasPrefix(base, from) {
		panic("api: the pattern of a permission changed shape")
	}
	return to + strings.TrimPrefix(base, from)
}

// regexpQuote escapes what the characters of a name mean in a pattern.
func regexpQuote(s string) string {
	return strings.NewReplacer(".", `\.`, "-", `\-`).Replace(s)
}

// optional makes a pattern accept the empty string too.
func optional(pattern string) string {
	return "^(" + strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$") + ")?$"
}

// rules by name. Every use gets a copy.
var rules = map[string]map[string]any{
	"tenant_id":  {"pattern": identity.TenantIDPattern},
	"role_id":    {"pattern": directory.RoleIDPattern},
	"permission": {"minLength": 1, "maxLength": directory.MaxPermission, "pattern": permissionPattern()},
	"name":       {"maxLength": directory.MaxName, "pattern": directory.NoControlPattern},
	"text":       {"pattern": directory.NoControlPattern},
	// The format "email" would be stricter than the server (identity.Email),
	// which takes any text with one "@" between a local part and a domain.
	"email": {"maxLength": identity.MaxEmail, "pattern": emailPattern},
	// An empty email is the same as no email.
	"email_or_empty": {"maxLength": identity.MaxEmail, "pattern": optional(emailPattern)},
	// A role holds the names of application permissions and Tugra's own
	// (tugra:users:read and the like), which a new permission may not be.
	"role_permission": {"anyOf": []any{
		map[string]any{"minLength": 1, "maxLength": directory.MaxPermission, "pattern": permissionPattern()},
		map[string]any{"enum": directory.ManagementPermissions},
	}},
	// An empty username is the same as no username, like an empty email.
	"username": {"maxLength": identity.MaxUsername, "pattern": optional(usernamePattern)},
	// The limit is in bytes and a character takes at least one byte, so a longer
	// text is always refused. A shorter text with many multi-byte characters can
	// be refused too, which a schema cannot say.
	"password":             {"minLength": directory.MinPassword, "maxLength": directory.MaxPasswordBytes},
	"audience":             {"maxLength": directory.MaxAudience, "pattern": audiencePattern},
	"uri":                  {"minLength": 1, "maxLength": directory.MaxURI, "pattern": uriPattern},
	"uris":                 {"maxItems": directory.MaxURIs},
	"uri_or_empty":         {"maxLength": directory.MaxURI, "pattern": optional(uriPattern)},
	"role_id_or_empty":     {"pattern": optional(directory.RoleIDPattern)},
	"logo":                 {"pattern": logoPattern},
	"scope":                {"enum": directory.Scopes},
	"grant":                {"enum": directory.Grants},
	"token_name":           {"minLength": 1, "maxLength": 100, "pattern": directory.NoControlPattern},
	"token_scopes":         {"minItems": 1, "maxItems": 100, "uniqueItems": true},
	"token_scope":          {"minLength": 1, "maxLength": directory.MaxPermission},
	"token_days":           {"minimum": 1, "maximum": directory.MaxPersonalTokenMaxDays},
	"token_max_days":       {"minimum": 0, "maximum": directory.MaxPersonalTokenMaxDays},
	"claim_key":            {"minLength": 1, "maxLength": directory.MaxMetadataKeyLength, "pattern": directory.NoControlPattern},
	"claim_keys":           {"maxItems": directory.MaxMetadataKeys, "uniqueItems": true},
	"page_title":           {"maxLength": directory.MaxPageTitle, "pattern": directory.NoControlPattern},
	"refresh":              {"minimum": directory.MinRefreshIdleSeconds, "maximum": directory.MaxRefreshMaxSeconds},
	"invitation_ttl":       {"minimum": directory.MinInvitationSeconds, "maximum": directory.MaxInvitationSeconds},
	"host":                 {"minLength": 1, "maxLength": mail.MaxHost, "pattern": mail.HostNamePattern},
	"port":                 {"minimum": 0, "maximum": 65535},
	"address":              {"maxLength": mail.MaxAddress, "pattern": mail.AddressPattern},
	"smtp_username":        {"maxLength": mail.MaxUsername, "pattern": directory.NoControlPattern},
	"smtp_password":        {"maxLength": mail.MaxPassword, "pattern": directory.NoControlPattern},
	"from_name":            {"maxLength": mail.MaxFromName, "pattern": directory.NoControlPattern},
	"sms_url":              {"minLength": 1, "maxLength": sms.MaxURL, "format": "uri"},
	"sms_secret":           {"minLength": sms.MinSecret, "maxLength": sms.MaxSecret, "pattern": directory.NoControlPattern},
	"phone_number":         {"minLength": 8, "maxLength": phone.MaxRaw, "pattern": `^[+0-9 ().-]+$`},
	"domain":               {"maxLength": mail.MaxHost, "pattern": mail.HostNamePattern},
	"domains":              {"maxItems": mail.MaxDomains},
	"idp_client_ids":       {"maxItems": idpstore.MaxAdditionalClientIDs, "uniqueItems": true},
	"idp_client_id":        {"minLength": 1, "maxLength": idpstore.MaxClientID, "pattern": idpstore.ClientIDPattern},
	"idp_roles":            {"maxItems": idpstore.MaxDefaultRoles, "uniqueItems": true},
	"idp_domains":          {"maxItems": idpstore.MaxAllowedDomains, "uniqueItems": true},
	"idp_domain":           {"maxLength": idpstore.MaxDomain, "pattern": idpstore.DomainPattern},
	"saml_url":             {"maxLength": saml.MaxURL, "pattern": directory.NoControlPattern},
	"saml_xml":             {"maxLength": saml.MaxMetadata},
	"saml_attribute":       {"maxLength": idpstore.MaxAttribute, "pattern": directory.NoControlPattern},
	"idp_issuer":           {"minLength": 1, "maxLength": idpstore.MaxIssuer, "pattern": directory.NoControlPattern},
	"idp_scopes":           {"maxItems": idpstore.MaxScopes, "uniqueItems": true},
	"idp_scope":            {"minLength": 1, "maxLength": 100, "pattern": idpstore.ScopePattern},
	"idp_button_label":     {"maxLength": 160, "pattern": directory.NoControlPattern},
	"idp_client_secret":    {"maxLength": idpstore.MaxClientSecret, "pattern": directory.NoControlPattern},
	"idp_microsoft_tenant": {"maxLength": 64, "pattern": optional(idpstore.MicrosoftTenantPattern)},
	"idp_apple_id":         {"maxLength": idpstore.MaxAppleID, "pattern": optional(idpstore.AppleIDPattern)},
	"idp_private_key":      {"maxLength": idpstore.MaxPrivateKey, "pattern": pemPattern},
	// The key of a provider is a fixed name or a slug (idpstore.ValidKey): the
	// slug pattern, without the reserved words that are not a fixed name and
	// without two hyphens in a row.
	"provider": providerKey(false),
	// The key of a generic provider (OpenID Connect or SAML) is a slug: none of
	// the reserved words, which hold the fixed names.
	"provider_generic": providerKey(true),
	"uuid":             {"format": "uuid"},
	// A cursor may be empty: it is the first page.
	"uuid_or_empty": {"pattern": `^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?$`},
	// The id of an audit event is a decimal number that fits in 63 bits.
	"event_id": {"pattern": `^([1-9][0-9]{0,17})?$`},
}

// emailPattern is what identity.Email accepts, as far as a pattern can say it:
// one "@" between a local part and a domain, neither empty, and no space or
// invisible character, also not one that normalizes to a space or an "@"
// (U+00A0, U+3000, U+FF20 and the like). The server trims the text and
// normalizes it first.
const emailPattern = `^` + emailChars + `+@` + emailChars + `+$`

const emailChars = `[^@\x00-\x20\x7f-\xa0\xad\u1680\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff\ufe6b\uff20]`

// providerKey is the schema of the key of a provider in a path. With generic
// the fixed names are left out too.
func providerKey(generic bool) map[string]any {
	var words []string
	for _, w := range directory.ReservedProviderKeys() {
		if generic || !idpstore.Fixed(w) {
			words = append(words, w)
		}
	}
	return map[string]any{
		"minLength": 3, "maxLength": 32,
		"pattern": `^[a-z][a-z0-9-]*[a-z0-9]$`,
		"not":     map[string]any{"anyOf": []any{map[string]any{"enum": words}, map[string]any{"pattern": "--"}}},
	}
}

// noNULPattern is text without a NUL byte, which the database cannot store.
const noNULPattern = `^[^\x00]*$`

// metadataValue is any JSON value, with no NUL byte in a string. A key may not
// hold one either, and the size limit (directory.MaxMetadataBytes) is in bytes
// of JSON, but OpenAPI 3.0 has no way to say the first (patternProperties is a
// keyword of later drafts) and no schema can say the second: a client has to
// check them.
func metadataValue() map[string]any {
	value := map[string]any{"$ref": "#/components/schemas/MetadataValue"}
	return map[string]any{"anyOf": []any{
		map[string]any{"type": "string", "nullable": true, "pattern": noNULPattern},
		map[string]any{"type": "number"},
		map[string]any{"type": "boolean"},
		map[string]any{"type": "array", "items": value},
		map[string]any{"type": "object", "additionalProperties": value},
	}}
}

// typeRules are the rules between the fields of a body: a user has an email or
// a username (or both).
var typeRules = map[string]map[string]any{
	"createUserBody": {"anyOf": []any{map[string]any{"required": []string{"email"}}, map[string]any{"required": []string{"username"}}}},
	"profileBody":    {"anyOf": []any{map[string]any{"required": []string{"email"}}, map[string]any{"required": []string{"username"}}}},
}

// pathRules are the rules of the path parameters, by name.
var pathRules = map[string]string{"tenant": "tenant_id", "role": "role_id", "client": "role_id", "permission": "permission", "user": "uuid", "session": "uuid", "identity": "uuid", "provider": "provider"}

// apply adds the rule to the schema. A rule that does not exist is a mistake in
// a tag, which the tests find.
func apply(schema map[string]any, name string) {
	rule, ok := rules[name]
	if !ok {
		panic("api: no value rule " + name)
	}
	for k, v := range rule {
		if list, ok := v.([]string); ok {
			v = slices.Clone(list)
		}
		schema[k] = v
	}
}
