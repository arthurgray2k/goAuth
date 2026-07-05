package api

import (
	"log/slog"
	"net/http"

	"github.com/arthurgray2k/goAuth/internal/middleware"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

// NewRouter builds and returns the application's HTTP router.
// All routes are prefixed with /api/v1. Global middleware (request ID, logging,
// recovery, CORS) is applied to every request. Protected routes additionally
// require a valid Bearer JWT.
func NewRouter(h *Handler, authLib auth.Auth, logger *slog.Logger, corsCfg middleware.CORSConfig) http.Handler {
	mux := http.NewServeMux()

	// ---- public routes ----
	mux.HandleFunc("GET /api/v1/health", h.Health)
	mux.HandleFunc("POST /api/v1/auth/register", h.Register)
	mux.HandleFunc("POST /api/v1/auth/login", h.Login)
	mux.HandleFunc("POST /api/v1/auth/logout", h.Logout)
	mux.HandleFunc("POST /api/v1/auth/refresh", h.Refresh)

	// ---- protected routes ----
	// Each protected handler is individually wrapped with Authenticate so that
	// public routes remain unaffected and the middleware order is explicit.
	mux.Handle("GET /api/v1/users/me",
		middleware.Chain(
			http.HandlerFunc(h.Me),
			middleware.Authenticate(authLib),
		),
	)

	// ---- global middleware stack ----
	// Order (outer → inner): RequestID → Recovery → Logger → CORS → mux
	return middleware.Chain(
		mux,
		middleware.RequestID,
		middleware.Recovery(logger),
		middleware.Logger(logger),
		middleware.CORS(corsCfg),
	)
}
