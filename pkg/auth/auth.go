package auth

import (
	"errors"
	"time"

	"github.com/arthurgray2k/goAuth/internal/jwt"
	"github.com/arthurgray2k/goAuth/internal/password"
)

var (
	// ErrInvalidToken is returned when a token is invalid.
	ErrInvalidToken = jwt.ErrInvalidToken
	// ErrExpiredToken is returned when a token is expired.
	ErrExpiredToken = jwt.ErrExpiredToken
	// ErrMismatchedHash is returned when a password does not match.
	ErrMismatchedHash = password.ErrMismatchedHash
	// ErrUnauthorized is returned when authorization fails.
	ErrUnauthorized = errors.New("auth: unauthorized access")
)

// Config represents the configuration required to initialize the Auth library.
type Config struct {
	// JWT settings
	JWTSecret        string
	JWTIssuer        string
	JWTAudience      string
	AccessExpiryMin  int
	RefreshExpiryMin int

	// Password Hash Settings
	// If Argon2Config is nil, default parameters will be used.
	Argon2Config *password.Argon2Config
}

// Claims represents the parsed JWT claims.
type Claims struct {
	UserID string
	Roles  []string
}

// Auth defines the public interface for the authentication library.
type Auth interface {
	// GenerateAccessToken issues a new JWT access token.
	GenerateAccessToken(userID string, roles []string) (string, error)
	// GenerateRefreshToken issues a new JWT refresh token.
	GenerateRefreshToken(userID string) (string, error)
	// ValidateToken parses and validates a JWT token.
	ValidateToken(tokenString string) (*Claims, error)
	// HashPassword securely hashes a password (Argon2id by default).
	HashPassword(pass string) (string, error)
	// VerifyPassword compares a plaintext password with an encoded hash.
	VerifyPassword(pass, encodedHash string) error
	// Authorize checks if the provided roles slice contains the required role.
	Authorize(roles []string, requiredRole string) error
}

type authImpl struct {
	tokenManager jwt.TokenManager
	hasher       password.Hasher
}

// New creates a new Auth instance.
func New(config Config) Auth {
	jwtConfig := jwt.Config{
		Secret:   config.JWTSecret,
		Issuer:   config.JWTIssuer,
		Audience: config.JWTAudience,
	}

	accessMin := config.AccessExpiryMin
	if accessMin <= 0 {
		accessMin = 15
	}
	jwtConfig.AccessExpiry = time.Duration(accessMin) * time.Minute

	refreshMin := config.RefreshExpiryMin
	if refreshMin <= 0 {
		refreshMin = 60 * 24 // 24 hours
	}
	jwtConfig.RefreshExpiry = time.Duration(refreshMin) * time.Minute

	tm := jwt.NewTokenManager(jwtConfig)

	var pConfig password.Argon2Config
	if config.Argon2Config != nil {
		pConfig = *config.Argon2Config
	} else {
		pConfig = password.DefaultArgon2Config
	}
	hasher := password.NewArgon2Hasher(pConfig)

	return &authImpl{
		tokenManager: tm,
		hasher:       hasher,
	}
}

func (a *authImpl) GenerateAccessToken(userID string, roles []string) (string, error) {
	return a.tokenManager.GenerateAccessToken(userID, roles)
}

func (a *authImpl) GenerateRefreshToken(userID string) (string, error) {
	return a.tokenManager.GenerateRefreshToken(userID)
}

func (a *authImpl) ValidateToken(tokenString string) (*Claims, error) {
	internalClaims, err := a.tokenManager.ValidateToken(tokenString)
	if err != nil {
		return nil, err
	}
	return &Claims{
		UserID: internalClaims.UserID,
		Roles:  internalClaims.Roles,
	}, nil
}

func (a *authImpl) HashPassword(pass string) (string, error) {
	return a.hasher.Hash(pass)
}

func (a *authImpl) VerifyPassword(pass, encodedHash string) error {
	return password.UniversalVerify(pass, encodedHash)
}

func (a *authImpl) Authorize(roles []string, requiredRole string) error {
	for _, r := range roles {
		if r == requiredRole {
			return nil
		}
	}
	return ErrUnauthorized
}
