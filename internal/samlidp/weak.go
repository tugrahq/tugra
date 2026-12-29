package samlidp

import (
	"context"
	"encoding/base64"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/saml"
)

// WarnWeakCertificates logs every identity provider and application of SAML
// that has a stored certificate with an RSA key under saml.MinRSABits. An
// earlier release accepted them. It changes nothing: they are refused where
// they are used.
func WarnWeakCertificates(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) error {
	rows, err := dbgen.New(pool).StoredSAMLCertificates(ctx)
	if err != nil {
		return err
	}
	for _, r := range rows {
		for _, c := range r.Certificates {
			der, err := base64.StdEncoding.DecodeString(c)
			if err != nil {
				continue
			}
			certs, err := saml.ParseCertificates([][]byte{der})
			if err != nil || !saml.WeakKey(certs[0]) {
				continue
			}
			logger.Warn("a SAML certificate has an RSA key under 2048 bits and is not used: replace it",
				"kind", r.Kind, "tenant", logsafe.Clean(r.TenantID), "id", logsafe.Clean(r.ID))
			break
		}
	}
	return nil
}
