// Package domain defines the core business entities for goAuth.
// These types are the authoritative representation of data in the application
// and are independent of any storage, HTTP, or CLI concerns.
package domain

import "time"

// User represents a registered user account.
type User struct {
	ID             string    `json:"id"`
	Username       string    `json:"username"`
	Email          string    `json:"email"`
	PassHash       string    `json:"-"` // Never serialized to JSON
	Roles          []string  `json:"roles"`
	Active         bool      `json:"active"`
	Locked         bool      `json:"locked"`
	FailedAttempts int       `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Role represents a named collection of permissions.
type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
}

// RefreshToken represents a persisted refresh token record.
// The Token field stores a hashed version of the actual token for security.
type RefreshToken struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	TokenHash string    `json:"-"` // Hashed token — never expose the raw token
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"created_at"`
}

// IsExpired reports whether the refresh token has passed its expiry time.
func (r *RefreshToken) IsExpired() bool {
	return time.Now().After(r.ExpiresAt)
}

// IsValid reports whether the refresh token is usable (not revoked and not expired).
func (r *RefreshToken) IsValid() bool {
	return !r.Revoked && !r.IsExpired()
}
