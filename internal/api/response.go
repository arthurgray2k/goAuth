// Package api provides the HTTP handlers and router for the goAuth REST API.
package api

import (
	"encoding/json"
	"net/http"
)

// envelope is the standard JSON response wrapper.
type envelope struct {
	Data    any    `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

// writeJSON serialises v as a JSON envelope under the "data" key and writes
// it to w with the given HTTP status code.
func writeJSON(w http.ResponseWriter, status int, data any) {
	respond(w, status, envelope{Data: data})
}

// writeMessage writes a plain success message envelope.
func writeMessage(w http.ResponseWriter, status int, message string) {
	respond(w, status, envelope{Message: message})
}

// writeError writes an error envelope with the given HTTP status code.
func writeError(w http.ResponseWriter, status int, message string) {
	respond(w, status, envelope{Error: message})
}

// respond encodes env as JSON and sends it to the client.
func respond(w http.ResponseWriter, status int, env envelope) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	if err := enc.Encode(env); err != nil {
		// Encoding into a ResponseWriter should not fail in practice;
		// log at the point of error rather than silently swallowing it.
		http.Error(w, `{"error":"internal server error"}`, http.StatusInternalServerError)
	}
}

// decodeJSON reads the request body and unmarshals it into dst.
// It enforces a 1 MiB body limit and returns a descriptive error on failure.
func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}
