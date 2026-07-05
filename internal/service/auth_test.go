package service_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/arthurgray2k/goAuth/internal/password"
	"github.com/arthurgray2k/goAuth/internal/repository/memory"
	"github.com/arthurgray2k/goAuth/internal/service"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

// testingArgon2 uses minimal parameters to keep tests fast.
var testingArgon2 = &password.Argon2Config{
	Time:    1,
	Memory:  16 * 1024,
	Threads: 2,
	KeyLen:  16,
	SaltLen: 8,
}

func newTestService() service.AuthService {
	a := auth.New(auth.Config{
		JWTSecret:        "test-secret-key-32-bytes-long!!!",
		JWTIssuer:        "goauth-test",
		JWTAudience:      "goauth-test-audience",
		AccessExpiryMin:  15,
		RefreshExpiryMin: 60,
		Argon2Config:     testingArgon2,
	})

	return service.NewAuthService(service.Config{
		Auth:          a,
		Users:         memory.NewUserRepository(),
		Tokens:        memory.NewTokenRepository(),
		Logger:        slog.Default(),
		RefreshExpiry: 24 * time.Hour,
	})
}

func TestRegister(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	t.Run("success", func(t *testing.T) {
		user, err := svc.Register(ctx, service.RegisterRequest{
			Username: "alice",
			Email:    "alice@example.com",
			Password: "StrongPass123!",
		})
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if user.ID == "" {
			t.Error("expected non-empty user ID")
		}
		if user.Username != "alice" {
			t.Errorf("expected username alice, got %s", user.Username)
		}
		if user.PassHash == "" {
			t.Error("expected a password hash to be set")
		}
		if len(user.Roles) == 0 || user.Roles[0] != "user" {
			t.Error("expected default role 'user' to be assigned")
		}
	})

	t.Run("duplicate email", func(t *testing.T) {
		svc2 := newTestService()
		_, err := svc2.Register(ctx, service.RegisterRequest{
			Username: "bob",
			Email:    "same@example.com",
			Password: "pass",
		})
		if err != nil {
			t.Fatalf("first register failed: %v", err)
		}
		_, err = svc2.Register(ctx, service.RegisterRequest{
			Username: "charlie",
			Email:    "same@example.com",
			Password: "pass",
		})
		if !errors.Is(err, service.ErrEmailTaken) {
			t.Errorf("expected ErrEmailTaken, got %v", err)
		}
	})

	t.Run("duplicate username", func(t *testing.T) {
		svc3 := newTestService()
		_, err := svc3.Register(ctx, service.RegisterRequest{
			Username: "dave",
			Email:    "dave1@example.com",
			Password: "pass",
		})
		if err != nil {
			t.Fatalf("first register failed: %v", err)
		}
		_, err = svc3.Register(ctx, service.RegisterRequest{
			Username: "dave",
			Email:    "dave2@example.com",
			Password: "pass",
		})
		if !errors.Is(err, service.ErrUsernameTaken) {
			t.Errorf("expected ErrUsernameTaken, got %v", err)
		}
	})
}

func TestLogin(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	_, err := svc.Register(ctx, service.RegisterRequest{
		Username: "eve",
		Email:    "eve@example.com",
		Password: "CorrectPass!",
	})
	if err != nil {
		t.Fatalf("setup register failed: %v", err)
	}

	t.Run("success by email", func(t *testing.T) {
		pair, err := svc.Login(ctx, service.LoginRequest{
			Identity: "eve@example.com",
			Password: "CorrectPass!",
		})
		if err != nil {
			t.Fatalf("expected successful login, got: %v", err)
		}
		if pair.AccessToken == "" || pair.RefreshToken == "" {
			t.Error("expected non-empty token pair")
		}
	})

	t.Run("success by username", func(t *testing.T) {
		pair, err := svc.Login(ctx, service.LoginRequest{
			Identity: "eve",
			Password: "CorrectPass!",
		})
		if err != nil {
			t.Fatalf("expected successful login by username, got: %v", err)
		}
		if pair.AccessToken == "" {
			t.Error("expected a non-empty access token")
		}
	})

	t.Run("wrong password", func(t *testing.T) {
		_, err := svc.Login(ctx, service.LoginRequest{
			Identity: "eve@example.com",
			Password: "WrongPass!",
		})
		if !errors.Is(err, service.ErrInvalidCredentials) {
			t.Errorf("expected ErrInvalidCredentials, got: %v", err)
		}
	})

	t.Run("unknown user", func(t *testing.T) {
		_, err := svc.Login(ctx, service.LoginRequest{
			Identity: "ghost@example.com",
			Password: "anything",
		})
		if !errors.Is(err, service.ErrInvalidCredentials) {
			t.Errorf("expected ErrInvalidCredentials, got: %v", err)
		}
	})
}

func TestAccountLockout(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	_, err := svc.Register(ctx, service.RegisterRequest{
		Username: "frank",
		Email:    "frank@example.com",
		Password: "SecurePass!",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Exhaust all allowed attempts.
	for i := 0; i < 5; i++ {
		_, err = svc.Login(ctx, service.LoginRequest{
			Identity: "frank@example.com",
			Password: "WrongPass!",
		})
		if !errors.Is(err, service.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}

	// The account should now be locked.
	_, err = svc.Login(ctx, service.LoginRequest{
		Identity: "frank@example.com",
		Password: "SecurePass!",
	})
	if !errors.Is(err, service.ErrAccountLocked) {
		t.Errorf("expected ErrAccountLocked after max attempts, got %v", err)
	}
}

func TestRefresh(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	_, err := svc.Register(ctx, service.RegisterRequest{
		Username: "grace",
		Email:    "grace@example.com",
		Password: "Pass123!",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	pair, err := svc.Login(ctx, service.LoginRequest{
		Identity: "grace@example.com",
		Password: "Pass123!",
	})
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	t.Run("success", func(t *testing.T) {
		newPair, err := svc.Refresh(ctx, pair.RefreshTokenID, pair.RefreshToken)
		if err != nil {
			t.Fatalf("refresh failed: %v", err)
		}
		if newPair.AccessToken == "" || newPair.RefreshToken == "" {
			t.Error("expected non-empty new token pair")
		}
		// The refresh token record ID must be rotated (a new UUID is always unique).
		if newPair.RefreshTokenID == pair.RefreshTokenID {
			t.Error("refresh token ID should be rotated — old ID must not match new ID")
		}
	})

	t.Run("replay attack — old token rejected", func(t *testing.T) {
		// Using the first pair again after rotation should fail.
		_, err := svc.Refresh(ctx, pair.RefreshTokenID, pair.RefreshToken)
		if !errors.Is(err, service.ErrInvalidRefreshToken) {
			t.Errorf("expected ErrInvalidRefreshToken on replay, got %v", err)
		}
	})
}

func TestLogout(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	_, err := svc.Register(ctx, service.RegisterRequest{
		Username: "henry",
		Email:    "henry@example.com",
		Password: "Pass123!",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	pair, err := svc.Login(ctx, service.LoginRequest{
		Identity: "henry@example.com",
		Password: "Pass123!",
	})
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}

	if err := svc.Logout(ctx, pair.RefreshTokenID); err != nil {
		t.Fatalf("logout failed: %v", err)
	}

	// Attempting to refresh after logout should fail.
	_, err = svc.Refresh(ctx, pair.RefreshTokenID, pair.RefreshToken)
	if !errors.Is(err, service.ErrInvalidRefreshToken) {
		t.Errorf("expected ErrInvalidRefreshToken after logout, got %v", err)
	}
}

func TestLogoutAll(t *testing.T) {
	svc := newTestService()
	ctx := context.Background()

	user, err := svc.Register(ctx, service.RegisterRequest{
		Username: "ida",
		Email:    "ida@example.com",
		Password: "Pass123!",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	pair1, _ := svc.Login(ctx, service.LoginRequest{
		Identity: "ida@example.com",
		Password: "Pass123!",
	})
	pair2, _ := svc.Login(ctx, service.LoginRequest{
		Identity: "ida@example.com",
		Password: "Pass123!",
	})

	if err := svc.LogoutAll(ctx, user.ID); err != nil {
		t.Fatalf("logout all failed: %v", err)
	}

	if _, err := svc.Refresh(ctx, pair1.RefreshTokenID, pair1.RefreshToken); !errors.Is(err, service.ErrInvalidRefreshToken) {
		t.Errorf("expected ErrInvalidRefreshToken for first session after logout all")
	}
	if _, err := svc.Refresh(ctx, pair2.RefreshTokenID, pair2.RefreshToken); !errors.Is(err, service.ErrInvalidRefreshToken) {
		t.Errorf("expected ErrInvalidRefreshToken for second session after logout all")
	}
}
