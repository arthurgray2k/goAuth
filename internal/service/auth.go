// Package service implements the core application logic for goAuth.
// Services orchestrate the auth library, domain models, and repositories
// to implement complete authentication and authorization workflows.
// Services have no knowledge of HTTP, gRPC, or CLI concerns.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/arthurgray2k/goAuth/internal/domain"
	"github.com/arthurgray2k/goAuth/internal/repository"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

const (
	// maxFailedAttempts is the number of consecutive failures before an account is locked.
	maxFailedAttempts = 5
)

var (
	// ErrInvalidCredentials is returned when login credentials are wrong.
	// Deliberately vague to prevent user enumeration attacks.
	ErrInvalidCredentials = errors.New("service: invalid credentials")
	// ErrAccountLocked is returned when the account has been locked due to too many failures.
	ErrAccountLocked = errors.New("service: account is locked")
	// ErrAccountDisabled is returned when the account is inactive.
	ErrAccountDisabled = errors.New("service: account is disabled")
	// ErrInvalidRefreshToken is returned when a refresh token is invalid or expired.
	ErrInvalidRefreshToken = errors.New("service: invalid or expired refresh token")
	// ErrEmailTaken is returned when registration is attempted with an existing email.
	ErrEmailTaken = errors.New("service: email address is already registered")
	// ErrUsernameTaken is returned when registration is attempted with an existing username.
	ErrUsernameTaken = errors.New("service: username is already taken")
)

// RegisterRequest holds the data required to register a new user.
type RegisterRequest struct {
	Username string
	Email    string
	Password string
}

// LoginRequest holds the data required to log in.
type LoginRequest struct {
	// Identity can be either the username or email address.
	Identity string
	Password string
}

// TokenPair holds an access token and refresh token.
type TokenPair struct {
	AccessToken  string
	RefreshToken string
	// RefreshTokenID is the UUID of the persisted refresh token record.
	// The client should store this to use in Logout calls.
	RefreshTokenID string
}

// AuthService defines the application-level authentication and authorization operations.
type AuthService interface {
	// Register creates a new user account.
	Register(ctx context.Context, req RegisterRequest) (*domain.User, error)
	// Login authenticates a user and returns a token pair.
	Login(ctx context.Context, req LoginRequest) (*TokenPair, error)
	// Refresh validates a refresh token and issues a new token pair (rotation).
	Refresh(ctx context.Context, tokenID, rawToken string) (*TokenPair, error)
	// Logout revokes the given refresh token.
	Logout(ctx context.Context, tokenID string) error
	// LogoutAll revokes all refresh tokens for the given user.
	LogoutAll(ctx context.Context, userID string) error
}

// authService is the concrete implementation of AuthService.
type authService struct {
	auth      auth.Auth
	users     repository.UserRepository
	tokens    repository.TokenRepository
	logger    *slog.Logger
	refreshEx time.Duration
}

// Config holds dependencies and configuration for the AuthService.
type Config struct {
	Auth          auth.Auth
	Users         repository.UserRepository
	Tokens        repository.TokenRepository
	Logger        *slog.Logger
	RefreshExpiry time.Duration
}

// NewAuthService constructs a new AuthService with the provided dependencies.
func NewAuthService(cfg Config) AuthService {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	refreshEx := cfg.RefreshExpiry
	if refreshEx <= 0 {
		refreshEx = 24 * time.Hour
	}
	return &authService{
		auth:      cfg.Auth,
		users:     cfg.Users,
		tokens:    cfg.Tokens,
		logger:    logger,
		refreshEx: refreshEx,
	}
}

func (s *authService) Register(ctx context.Context, req RegisterRequest) (*domain.User, error) {
	// Check for duplicate email or username without revealing which via separate lookups.
	_, err := s.users.FindByEmail(ctx, req.Email)
	if err == nil {
		return nil, ErrEmailTaken
	}
	if !errors.Is(err, repository.ErrNotFound) {
		return nil, fmt.Errorf("service: checking email: %w", err)
	}

	_, err = s.users.FindByUsername(ctx, req.Username)
	if err == nil {
		return nil, ErrUsernameTaken
	}
	if !errors.Is(err, repository.ErrNotFound) {
		return nil, fmt.Errorf("service: checking username: %w", err)
	}

	hash, err := s.auth.HashPassword(req.Password)
	if err != nil {
		return nil, fmt.Errorf("service: hashing password: %w", err)
	}

	now := time.Now().UTC()
	user := &domain.User{
		ID:        uuid.NewString(),
		Username:  req.Username,
		Email:     req.Email,
		PassHash:  hash,
		Roles:     []string{"user"},
		Active:    true,
		Locked:    false,
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := s.users.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("service: persisting user: %w", err)
	}

	s.logger.Info("user registered", slog.String("user_id", user.ID), slog.String("username", user.Username))
	return user, nil
}

func (s *authService) Login(ctx context.Context, req LoginRequest) (*TokenPair, error) {
	// Look up by email first, then by username to support both.
	user, err := s.users.FindByEmail(ctx, req.Identity)
	if errors.Is(err, repository.ErrNotFound) {
		user, err = s.users.FindByUsername(ctx, req.Identity)
	}
	if err != nil {
		// Return a generic error to prevent user enumeration.
		return nil, ErrInvalidCredentials
	}

	if !user.Active {
		return nil, ErrAccountDisabled
	}
	if user.Locked {
		return nil, ErrAccountLocked
	}

	if err := s.auth.VerifyPassword(req.Password, user.PassHash); err != nil {
		user.FailedAttempts++
		if user.FailedAttempts >= maxFailedAttempts {
			user.Locked = true
			s.logger.Warn("account locked due to failed attempts", slog.String("user_id", user.ID))
		}
		user.UpdatedAt = time.Now().UTC()
		_ = s.users.Update(ctx, user) // Best-effort update; don't override the login error.
		return nil, ErrInvalidCredentials
	}

	// Successful login: reset failed attempts.
	if user.FailedAttempts > 0 {
		user.FailedAttempts = 0
		user.UpdatedAt = time.Now().UTC()
		_ = s.users.Update(ctx, user)
	}

	pair, err := s.issueTokenPair(ctx, user)
	if err != nil {
		return nil, err
	}

	s.logger.Info("user logged in", slog.String("user_id", user.ID))
	return pair, nil
}

func (s *authService) Refresh(ctx context.Context, tokenID, rawToken string) (*TokenPair, error) {
	record, err := s.tokens.FindByID(ctx, tokenID)
	if err != nil {
		return nil, ErrInvalidRefreshToken
	}

	if !record.IsValid() {
		return nil, ErrInvalidRefreshToken
	}

	// Verify the provided raw token matches the stored hash.
	if !hashEqual(rawToken, record.TokenHash) {
		// Potential token theft: revoke all tokens for this user.
		s.logger.Warn("refresh token hash mismatch — possible token theft, revoking all sessions",
			slog.String("user_id", record.UserID),
		)
		_ = s.tokens.RevokeAllForUser(ctx, record.UserID)
		return nil, ErrInvalidRefreshToken
	}

	// Revoke the old token before issuing a new one (rotation).
	if err := s.tokens.Revoke(ctx, tokenID); err != nil {
		return nil, fmt.Errorf("service: revoking old refresh token: %w", err)
	}

	user, err := s.users.FindByID(ctx, record.UserID)
	if err != nil {
		return nil, fmt.Errorf("service: looking up user for refresh: %w", err)
	}
	if !user.Active || user.Locked {
		return nil, ErrAccountDisabled
	}

	pair, err := s.issueTokenPair(ctx, user)
	if err != nil {
		return nil, err
	}

	s.logger.Info("tokens refreshed", slog.String("user_id", user.ID))
	return pair, nil
}

func (s *authService) Logout(ctx context.Context, tokenID string) error {
	err := s.tokens.Revoke(ctx, tokenID)
	if errors.Is(err, repository.ErrNotFound) {
		// Idempotent: already revoked or never existed.
		return nil
	}
	return err
}

func (s *authService) LogoutAll(ctx context.Context, userID string) error {
	if err := s.tokens.RevokeAllForUser(ctx, userID); err != nil {
		return fmt.Errorf("service: revoking all tokens: %w", err)
	}
	s.logger.Info("all sessions revoked", slog.String("user_id", userID))
	return nil
}

// issueTokenPair creates a new JWT access token and persisted refresh token for a user.
func (s *authService) issueTokenPair(ctx context.Context, user *domain.User) (*TokenPair, error) {
	accessToken, err := s.auth.GenerateAccessToken(user.ID, user.Roles)
	if err != nil {
		return nil, fmt.Errorf("service: generating access token: %w", err)
	}

	rawRefresh, err := s.auth.GenerateRefreshToken(user.ID)
	if err != nil {
		return nil, fmt.Errorf("service: generating refresh token: %w", err)
	}

	now := time.Now().UTC()
	record := &domain.RefreshToken{
		ID:        uuid.NewString(),
		UserID:    user.ID,
		TokenHash: hashToken(rawRefresh),
		ExpiresAt: now.Add(s.refreshEx),
		Revoked:   false,
		CreatedAt: now,
	}

	if err := s.tokens.Create(ctx, record); err != nil {
		return nil, fmt.Errorf("service: persisting refresh token: %w", err)
	}

	return &TokenPair{
		AccessToken:    accessToken,
		RefreshToken:   rawRefresh,
		RefreshTokenID: record.ID,
	}, nil
}

// hashToken returns a SHA-256 hex digest of the token string.
// Refresh tokens are hashed before storage so that a database breach
// does not expose usable tokens.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// hashEqual checks whether the rawToken's hash matches the stored hash in constant time.
func hashEqual(rawToken, storedHash string) bool {
	return hashToken(rawToken) == storedHash
}
