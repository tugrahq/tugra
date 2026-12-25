// Package config reads the settings Tugra needs before it can start.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/egress"
)

const keySize = 32

// The audit retention is a number of days. A short one would let anyone who can
// make events also make them disappear, so there is a floor.
const (
	MinAuditRetentionDays = 30
	maxAuditRetentionDays = 36500
)

// Config holds the bootstrap settings.
type Config struct {
	ListenAddr    string
	DatabaseURL   string
	PublicURL     string // without a trailing slash
	EncryptionKey []byte
	// DecryptKeys are further encryption keys that only decrypt, used while the
	// encryption key is rotated.
	DecryptKeys [][]byte
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header is
	// believed. It is empty by default.
	TrustedProxies []netip.Prefix
	// AuditRetention is how long audit events are kept, for the whole instance.
	// Zero keeps them without limit.
	AuditRetention time.Duration
	// Panel tells whether the admin panel is served at /admin/. It is on unless
	// TUGRA_PANEL_ENABLED says false.
	Panel bool
	// Outbound is the rule for requests to URLs that administrators supply
	// (internal/egress). It is read from the environment only, never from the
	// database, the management API or the panel, so that no tenant
	// administrator can widen it.
	Outbound *egress.Policy
	// OutboundAllowedHosts is the number of entries of TUGRA_OUTBOUND_ALLOWED_HOSTS,
	// for the log.
	OutboundAllowedHosts int
	// LDAPAllowPlain lets an LDAP server be used over ldap:// without StartTLS.
	// For tests and local development only; off unless TUGRA_LDAP_ALLOW_PLAIN is
	// true. Like Outbound, it is read from the environment only.
	LDAPAllowPlain bool
	// ConfigPath is the declarative configuration file, empty if there is none.
	ConfigPath string

	// The initial system administrator, used only while there is none.
	AdminEmail    string
	AdminUsername string
	AdminPassword string
}

// Load reads the settings through getenv and reports every problem at once.
// Errors never contain secret values.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	required := func(name string) string {
		v := getenv(name)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
		return v
	}

	c := Config{ListenAddr: getenv("TUGRA_LISTEN_ADDR"), DatabaseURL: required("TUGRA_DATABASE_URL")}
	c.ConfigPath = getenv("TUGRA_CONFIG")
	c.AdminEmail = getenv("TUGRA_ADMIN_EMAIL")
	c.AdminUsername = getenv("TUGRA_ADMIN_USERNAME")
	c.AdminPassword = getenv("TUGRA_ADMIN_PASSWORD")
	c.Panel = true
	if v := strings.TrimSpace(getenv("TUGRA_PANEL_ENABLED")); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("TUGRA_PANEL_ENABLED must be true or false"))
		}
		c.Panel = on
	}
	if c.ListenAddr == "" {
		c.ListenAddr = ":8080"
	}

	if v := required("TUGRA_PUBLIC_URL"); v != "" {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(v, "#") {
			errs = append(errs, errors.New("TUGRA_PUBLIC_URL must be an absolute http or https URL without user info, query or fragment"))
		}
		c.PublicURL = strings.TrimRight(v, "/")
	}

	proxies, err := clientip.ParseList(getenv("TUGRA_TRUSTED_PROXIES"))
	if err != nil {
		errs = append(errs, err)
	}
	c.TrustedProxies = proxies

	outbound, outboundErr := egress.ParseAllowList(getenv("TUGRA_OUTBOUND_ALLOWED_HOSTS"))
	if outboundErr != nil {
		errs = append(errs, errors.New("TUGRA_OUTBOUND_ALLOWED_HOSTS must be a comma separated list of host names, host:port, addresses or CIDR ranges, none of them /0"))
	}
	loopback := false
	if v := strings.TrimSpace(getenv("TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP")); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP must be true or false"))
		}
		loopback = on
	}
	if v := strings.TrimSpace(getenv("TUGRA_LDAP_ALLOW_PLAIN")); v != "" {
		on, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("TUGRA_LDAP_ALLOW_PLAIN must be true or false"))
		}
		c.LDAPAllowPlain = on
	}
	if outboundErr == nil {
		c.Outbound, _ = egress.ParsePolicy(outbound, loopback)
		c.OutboundAllowedHosts = len(outbound)
	}

	if v := strings.TrimSpace(getenv("TUGRA_AUDIT_RETENTION_DAYS")); v != "" {
		days, err := strconv.Atoi(v)
		if err != nil || days < MinAuditRetentionDays || days > maxAuditRetentionDays {
			errs = append(errs, fmt.Errorf("TUGRA_AUDIT_RETENTION_DAYS must be a whole number of days from %d to %d, or unset to keep audit events without limit", MinAuditRetentionDays, maxAuditRetentionDays))
		} else {
			c.AuditRetention = time.Duration(days) * 24 * time.Hour
		}
	}

	if v := required("TUGRA_ENCRYPTION_KEY"); v != "" {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != keySize {
			errs = append(errs, fmt.Errorf("TUGRA_ENCRYPTION_KEY must be %d random bytes in base64", keySize))
		} else if weakKey(key) {
			errs = append(errs, errors.New(weakKeyMessage("TUGRA_ENCRYPTION_KEY")))
		}
		c.EncryptionKey = key
	}

	n := 0
	for v := range strings.SplitSeq(getenv("TUGRA_ENCRYPTION_DECRYPT_KEYS"), ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		n++
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != keySize {
			errs = append(errs, fmt.Errorf("TUGRA_ENCRYPTION_DECRYPT_KEYS: key %d must be %d random bytes in base64", n, keySize))
		}
		// A weak key is allowed here: it is how an instance moves away from one.
		c.DecryptKeys = append(c.DecryptKeys, key)
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}

// minDistinctKeyBytes is how many different byte values a key must have. A
// random 32 byte key has about 28 of them, and one with fewer than 16 is as
// likely as winning a lottery many times in a row: it was made by hand, such as
// all zeros or one repeated character.
const minDistinctKeyBytes = 16

// weakKey reports whether key is obviously not random: all bytes the same, or
// fewer than minDistinctKeyBytes different values.
func weakKey(key []byte) bool {
	var seen [256]bool
	distinct := 0
	for _, b := range key {
		if !seen[b] {
			seen[b] = true
			distinct++
		}
	}
	return distinct < minDistinctKeyBytes
}

func weakKeyMessage(name string) string {
	return name + " is too weak: it repeats a few byte values, it is not random. Make one with: openssl rand -base64 32. To replace a key that is in use, see \"Rotating the encryption key\" in docs/installation.md: the old key goes to TUGRA_ENCRYPTION_DECRYPT_KEYS"
}
