package jwt_test

import (
	"testing"
	"time"

	internaljwt "github.com/arthurgray2k/goAuth/internal/jwt"
)

func TestTokenManager(t *testing.T) {
	config := internaljwt.Config{
		Secret:        "supersecretkey",
		Issuer:        "goauth",
		Audience:      "goauth-clients",
		AccessExpiry:  15 * time.Minute,
		RefreshExpiry: 24 * time.Hour,
	}

	tm := internaljwt.NewTokenManager(config)
	userID := "user-123"
	roles := []string{"admin"}

	t.Run("AccessToken", func(t *testing.T) {
		token, err := tm.GenerateAccessToken(userID, roles)
		if err != nil {
			t.Fatalf("failed to generate access token: %v", err)
		}

		claims, err := tm.ValidateToken(token)
		if err != nil {
			t.Fatalf("failed to validate token: %v", err)
		}

		if claims.UserID != userID {
			t.Errorf("expected UserID %s, got %s", userID, claims.UserID)
		}
		if len(claims.Roles) != 1 || claims.Roles[0] != "admin" {
			t.Errorf("expected roles %v, got %v", roles, claims.Roles)
		}
	})

	t.Run("ExpiredToken", func(t *testing.T) {
		expiredConfig := config
		expiredConfig.AccessExpiry = -1 * time.Minute
		tmExpired := internaljwt.NewTokenManager(expiredConfig)

		token, err := tmExpired.GenerateAccessToken(userID, roles)
		if err != nil {
			t.Fatalf("failed to generate access token: %v", err)
		}

		_, err = tmExpired.ValidateToken(token)
		if err != internaljwt.ErrExpiredToken {
			t.Errorf("expected ErrExpiredToken, got %v", err)
		}
	})
	t.Run("RefreshToken", func(t *testing.T) {
		token, err := tm.GenerateRefreshToken(userID)
		if err != nil {
			t.Fatalf("failed to generate refresh token: %v", err)
		}

		claims, err := tm.ValidateToken(token)
		if err != nil {
			t.Fatalf("failed to validate token: %v", err)
		}

		if claims.UserID != userID {
			t.Errorf("expected UserID %s, got %s", userID, claims.UserID)
		}
		if len(claims.Roles) != 0 {
			t.Errorf("expected no roles for refresh token, got %v", claims.Roles)
		}
	})
}
