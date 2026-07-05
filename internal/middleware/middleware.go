// Package middleware provides composable HTTP middleware for goAuth.
// Each middleware is a func(http.Handler) http.Handler and can be combined
// using the Chain helper for clean, ordered middleware stacks.
package middleware

import (
	"context"
	"net/http"
)

// Middleware is a function that wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

// Chain applies middlewares to h in order: the first middleware listed
// is the outermost (first to receive the request, last to send the response).
func Chain(h http.Handler, middlewares ...Middleware) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return h
}

// contextKey is an unexported type for context keys defined in this package,
// preventing key collisions with other packages.
type contextKey string

const (
	// claimsKey is the context key for storing authenticated JWT claims.
	claimsKey contextKey = "auth_claims"
	// requestIDKey is the context key for storing the request ID.
	requestIDKey contextKey = "request_id"
)

// ClaimsFromContext retrieves the authenticated claims stored in ctx by the
// Authenticate middleware. Returns nil if not present.
func ClaimsFromContext(ctx context.Context) *ContextClaims {
	v, _ := ctx.Value(claimsKey).(*ContextClaims)
	return v
}

// RequestIDFromContext retrieves the request ID stored in ctx by the
// RequestID middleware.
func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

// ContextClaims holds the authenticated user data propagated via context.
type ContextClaims struct {
	UserID string
	Roles  []string
}

// withClaims returns a new context with the given claims stored.
func withClaims(ctx context.Context, claims *ContextClaims) context.Context {
	return context.WithValue(ctx, claimsKey, claims)
}

// withRequestID returns a new context with the given request ID stored.
func withRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// writeError writes a plain JSON error response with the given status code.
// It is used internally by middleware that needs to short-circuit the chain.
func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	//nolint:errcheck // best-effort write; nothing to do on failure
	_, _ = w.Write([]byte(`{"error":"` + jsonEscape(message) + `"}`))
}

// jsonEscape escapes a string for safe embedding in a JSON value.
// This is a minimal implementation; it handles the characters most likely
// to appear in error messages without pulling in encoding/json.
func jsonEscape(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			out = append(out, '\\', '"')
		case '\\':
			out = append(out, '\\', '\\')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}
