package middleware

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

const requestIDHeader = "X-Request-ID"

// RequestID is a middleware that assigns a unique request ID to every incoming
// request. If the client provides an X-Request-ID header, it is echoed back;
// otherwise a new cryptographically random ID is generated.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(requestIDHeader)
		if id == "" {
			id = generateID()
		}

		// Propagate the ID in both the response header and the request context.
		w.Header().Set(requestIDHeader, id)
		r = r.WithContext(withRequestID(r.Context(), id))

		next.ServeHTTP(w, r)
	})
}

// generateID returns a 16-byte (128-bit) random hex string.
func generateID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
