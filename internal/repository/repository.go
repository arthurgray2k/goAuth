// Package repository defines the storage interfaces for goAuth.
// All persistence logic must implement these interfaces, ensuring that
// business logic remains decoupled from any specific storage backend.
package repository

import (
	"context"
	"errors"

	"github.com/arthurgray2k/goAuth/internal/domain"
)

var (
	// ErrNotFound is returned when a requested record does not exist.
	ErrNotFound = errors.New("repository: record not found")
	// ErrConflict is returned when a record already exists (e.g. duplicate email).
	ErrConflict = errors.New("repository: record already exists")
)

// UserRepository defines persistence operations for User entities.
type UserRepository interface {
	// Create persists a new user. Returns ErrConflict if username or email is taken.
	Create(ctx context.Context, user *domain.User) error
	// FindByID retrieves a user by their unique ID. Returns ErrNotFound if absent.
	FindByID(ctx context.Context, id string) (*domain.User, error)
	// FindByUsername retrieves a user by their username. Returns ErrNotFound if absent.
	FindByUsername(ctx context.Context, username string) (*domain.User, error)
	// FindByEmail retrieves a user by their email. Returns ErrNotFound if absent.
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
	// Update persists changes to an existing user. Returns ErrNotFound if absent.
	Update(ctx context.Context, user *domain.User) error
	// Delete removes a user by their ID. Returns ErrNotFound if absent.
	Delete(ctx context.Context, id string) error
	// List retrieves all users. Supports basic pagination via offset and limit.
	List(ctx context.Context, offset, limit int) ([]*domain.User, error)
}

// RoleRepository defines persistence operations for Role entities.
type RoleRepository interface {
	// Create persists a new role. Returns ErrConflict if name is taken.
	Create(ctx context.Context, role *domain.Role) error
	// FindByID retrieves a role by its ID. Returns ErrNotFound if absent.
	FindByID(ctx context.Context, id string) (*domain.Role, error)
	// FindByName retrieves a role by its name. Returns ErrNotFound if absent.
	FindByName(ctx context.Context, name string) (*domain.Role, error)
	// Update persists changes to an existing role. Returns ErrNotFound if absent.
	Update(ctx context.Context, role *domain.Role) error
	// Delete removes a role by its ID. Returns ErrNotFound if absent.
	Delete(ctx context.Context, id string) error
	// List retrieves all roles.
	List(ctx context.Context) ([]*domain.Role, error)
}

// TokenRepository defines persistence operations for RefreshToken entities.
type TokenRepository interface {
	// Create persists a new refresh token record.
	Create(ctx context.Context, token *domain.RefreshToken) error
	// FindByID retrieves a refresh token by its ID. Returns ErrNotFound if absent.
	FindByID(ctx context.Context, id string) (*domain.RefreshToken, error)
	// FindByUserID retrieves all refresh tokens for a specific user.
	FindByUserID(ctx context.Context, userID string) ([]*domain.RefreshToken, error)
	// Revoke marks a refresh token as revoked by its ID. Returns ErrNotFound if absent.
	Revoke(ctx context.Context, id string) error
	// RevokeAllForUser revokes all active refresh tokens for a given user.
	RevokeAllForUser(ctx context.Context, userID string) error
	// DeleteExpired removes all expired and revoked tokens (for cleanup).
	DeleteExpired(ctx context.Context) error
}
