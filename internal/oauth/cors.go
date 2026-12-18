package oauth

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/logsafe"
)

// preflight answers the preflight request of a browser for an endpoint of
// tenant. The request does not say which client the call is for, so it allows
// the origin if a client of the tenant has a redirect URI at it. Credentials
// such as cookies are never allowed. methods and headers are what the endpoint
// accepts.
func preflight(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool, logger *slog.Logger, tenant string, methods []string, headers string) {
	h := w.Header()
	h.Add("Vary", "Origin")
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	origin := r.Header.Get("Origin")
	if origin == "" || !slices.Contains(methods, r.Header.Get("Access-Control-Request-Method")) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	allowed, err := OriginAllowedFor(r.Context(), pool, tenant, origin)
	if err != nil {
		logger.Error("cannot read the redirect URIs", "tenant", logsafe.Clean(tenant), "error", err.Error())
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	if allowed {
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
		h.Set("Access-Control-Allow-Headers", headers)
		h.Set("Access-Control-Max-Age", "600")
	}
	w.WriteHeader(http.StatusNoContent)
}

// OriginAllowedFor reports whether a client of the tenant that can sign users
// in has a redirect URI at origin. Public documents of a tenant, which do not
// say which client asks, are readable by the pages of these origins.
func OriginAllowedFor(ctx context.Context, pool *pgxpool.Pool, tenant, origin string) (bool, error) {
	if origin == "" {
		return false, nil
	}
	rows, err := dbgen.New(pool).ClientRedirectURIs(ctx, tenant)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(rows, func(uris []string) bool { return originAllowed(uris, origin) }), nil
}
