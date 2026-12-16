package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/keys"
)

const (
	jwksPath      = "/.well-known/jwks.json"
	discoveryPath = "/.well-known/openid-configuration"
	// Verifiers that meet an unknown key id fetch the keys again.
	cacheControl = "public, max-age=300"
)

// PublicKeys returns the keys of a tenant or of the system realm, and
// keys.ErrNotFound for a tenant that does not exist.
type PublicKeys func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error)

type discoveryDocument struct {
	Issuer            string   `json:"issuer"`
	JWKSURI           string   `json:"jwks_uri"`
	SubjectTypes      []string `json:"subject_types_supported"`
	SigningAlgorithms []string `json:"id_token_signing_alg_values_supported"`
}

// discovery adds the public documents of every issuer: one per tenant under
// /t/, and one for the system realm.
func discovery(mux *http.ServeMux, publicURL string, publicKeys PublicKeys, logger *slog.Logger) {
	serve := func(document func(issuer string, set jose.JSONWebKeySet) any) (tenant, system http.HandlerFunc) {
		respond := func(w http.ResponseWriter, r *http.Request, realm, issuerPath string) {
			set, err := publicKeys(r.Context(), realm)
			if errors.Is(err, keys.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			if err != nil {
				logger.Error("cannot read signing keys", "tenant", realm, "error", err.Error())
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cacheControl)
			if err := json.NewEncoder(w).Encode(document(publicURL+issuerPath, set)); err != nil {
				logger.Debug("cannot write response", "error", err.Error())
			}
		}
		return func(w http.ResponseWriter, r *http.Request) {
				id := r.PathValue("tenant")
				if identity.TenantID(id) != nil { // includes the reserved id of the system realm
					http.NotFound(w, r)
					return
				}
				respond(w, r, id, "/t/"+id)
			}, func(w http.ResponseWriter, r *http.Request) {
				respond(w, r, "system", "/system")
			}
	}
	handle := func(path string, document func(string, jose.JSONWebKeySet) any) {
		tenant, system := serve(document)
		mux.HandleFunc("GET /t/{tenant}"+path, tenant)
		mux.HandleFunc("GET /system"+path, system)
	}
	handle(jwksPath, func(_ string, set jose.JSONWebKeySet) any { return set })
	handle(discoveryPath, func(issuer string, _ jose.JSONWebKeySet) any {
		return discoveryDocument{
			Issuer:            issuer,
			JWKSURI:           issuer + jwksPath,
			SubjectTypes:      []string{"public"},
			SigningAlgorithms: []string{string(jose.RS256)},
		}
	})
}
