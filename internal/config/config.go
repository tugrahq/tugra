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
		c.DecryptKeys = append(c.DecryptKeys, key)
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}
