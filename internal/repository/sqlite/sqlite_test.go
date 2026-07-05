package sqlite_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/arthurgray2k/goAuth/internal/domain"
	"github.com/arthurgray2k/goAuth/internal/repository"
	"github.com/arthurgray2k/goAuth/internal/repository/sqlite"
)

func TestSQLiteRepository(t *testing.T) {
	dbFile := "./test_goauth.db"
	defer os.Remove(dbFile)

	userRepo, tokenRepo, closeDB, err := sqlite.NewRepository(dbFile)
	if err != nil {
		t.Fatalf("failed to create sqlite repo: %v", err)
	}
	defer closeDB()

	ctx := context.Background()
	now := time.Now().Round(time.Second).UTC() // SQLite datetime string format parsing matches second precision

	user := &domain.User{
		ID:        "user-test-id",
		Username:  "sqlite_user",
		Email:     "sqlite@example.com",
		PassHash:  "hashed_pw",
		Roles:     []string{"user", "admin"},
		Active:    true,
		Locked:    false,
		CreatedAt: now,
		UpdatedAt: now,
	}

	t.Run("Create user", func(t *testing.T) {
		err := userRepo.Create(ctx, user)
		if err != nil {
			t.Fatalf("failed to create user: %v", err)
		}

		// Conflict
		err = userRepo.Create(ctx, user)
		if !errors.Is(err, repository.ErrConflict) {
			t.Errorf("expected ErrConflict, got: %v", err)
		}
	})

	t.Run("FindByID user", func(t *testing.T) {
		u, err := userRepo.FindByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to find user: %v", err)
		}
		if u.Username != user.Username {
			t.Errorf("expected username %s, got %s", user.Username, u.Username)
		}
		if len(u.Roles) != 2 || u.Roles[0] != "user" || u.Roles[1] != "admin" {
			t.Errorf("expected roles %v, got %v", user.Roles, u.Roles)
		}
		if !u.CreatedAt.Equal(user.CreatedAt) {
			t.Errorf("expected CreatedAt %v, got %v", user.CreatedAt, u.CreatedAt)
		}
	})

	t.Run("FindByUsername user", func(t *testing.T) {
		u, err := userRepo.FindByUsername(ctx, user.Username)
		if err != nil {
			t.Fatalf("failed to find user by username: %v", err)
		}
		if u.ID != user.ID {
			t.Errorf("expected ID %s, got %s", user.ID, u.ID)
		}
	})

	t.Run("Update user", func(t *testing.T) {
		user.Active = false
		user.Roles = []string{"user"}
		user.UpdatedAt = time.Now().Round(time.Second).UTC()

		err := userRepo.Update(ctx, user)
		if err != nil {
			t.Fatalf("failed to update user: %v", err)
		}

		u, err := userRepo.FindByID(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to fetch updated user: %v", err)
		}
		if u.Active != false {
			t.Error("expected user active to be false")
		}
		if len(u.Roles) != 1 || u.Roles[0] != "user" {
			t.Errorf("expected updated roles [user], got %v", u.Roles)
		}
	})

	t.Run("List users", func(t *testing.T) {
		list, err := userRepo.List(ctx, 0, 10)
		if err != nil {
			t.Fatalf("failed to list users: %v", err)
		}
		if len(list) != 1 {
			t.Errorf("expected list length 1, got %d", len(list))
		}
	})

	t.Run("Create and Find Token", func(t *testing.T) {
		token := &domain.RefreshToken{
			ID:        "token-123",
			UserID:    user.ID,
			TokenHash: "hash",
			ExpiresAt: now.Add(time.Hour),
			Revoked:   false,
			CreatedAt: now,
		}

		err := tokenRepo.Create(ctx, token)
		if err != nil {
			t.Fatalf("failed to create token: %v", err)
		}

		tok, err := tokenRepo.FindByID(ctx, token.ID)
		if err != nil {
			t.Fatalf("failed to find token: %v", err)
		}
		if tok.UserID != token.UserID {
			t.Errorf("expected UserID %s, got %s", token.UserID, tok.UserID)
		}
	})

	t.Run("Delete user", func(t *testing.T) {
		err := userRepo.Delete(ctx, user.ID)
		if err != nil {
			t.Fatalf("failed to delete user: %v", err)
		}

		_, err = userRepo.FindByID(ctx, user.ID)
		if !errors.Is(err, repository.ErrNotFound) {
			t.Errorf("expected ErrNotFound, got %v", err)
		}
	})
}
