package auth_test

import (
	"testing"

	"github.com/arthurgray2k/goAuth/internal/password"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

func TestAuthLibrary(t *testing.T) {
	// Use testing config to keep Argon2 fast during tests
	testingArgon2 := &password.Argon2Config{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 2,
		KeyLen:  16,
		SaltLen: 8,
	}

	config := auth.Config{
		JWTSecret:    "supersecret",
		JWTIssuer:    "test",
		JWTAudience:  "test-audience",
		Argon2Config: testingArgon2,
	}

	a := auth.New(config)
	userID := "user-456"
	roles := []string{"admin", "user"}

	t.Run("Tokens", func(t *testing.T) {
		accessToken, err := a.GenerateAccessToken(userID, roles)
		if err != nil {
			t.Fatalf("failed to generate access token: %v", err)
		}

		claims, err := a.ValidateToken(accessToken)
		if err != nil {
			t.Fatalf("failed to validate token: %v", err)
		}
		if claims.UserID != userID {
			t.Errorf("expected user ID %s, got %s", userID, claims.UserID)
		}

		err = a.Authorize(claims.Roles, "admin")
		if err != nil {
			t.Errorf("expected authorization to succeed for admin role")
		}

		err = a.Authorize(claims.Roles, "superadmin")
		if err != auth.ErrUnauthorized {
			t.Errorf("expected ErrUnauthorized, got %v", err)
		}
	})

	t.Run("Passwords", func(t *testing.T) {
		pass := "myStrongPassword"
		hash, err := a.HashPassword(pass)
		if err != nil {
			t.Fatalf("failed to hash password: %v", err)
		}

		err = a.VerifyPassword(pass, hash)
		if err != nil {
			t.Fatalf("failed to verify password: %v", err)
		}

		err = a.VerifyPassword("wrong", hash)
		if err == nil {
			t.Fatalf("expected error verifying wrong password")
		}
	})
}
