package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arthurgray2k/goAuth/internal/domain"
	"github.com/arthurgray2k/goAuth/internal/repository"
	"github.com/arthurgray2k/goAuth/internal/repository/memory"
)

func TestUserRepository(t *testing.T) {
	repo := memory.NewUserRepository()
	ctx := context.Background()

	u := &domain.User{
		ID:       "user-1",
		Username: "alice",
		Email:    "alice@example.com",
	}

	// Test Create
	if err := repo.Create(ctx, u); err != nil {
		t.Fatalf("unexpected error on Create: %v", err)
	}

	// Test Create conflict
	if err := repo.Create(ctx, u); !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected ErrConflict, got: %v", err)
	}

	// Test FindByID
	found, err := repo.FindByID(ctx, "user-1")
	if err != nil {
		t.Fatalf("unexpected error on FindByID: %v", err)
	}
	if found.Username != "alice" {
		t.Errorf("expected username alice, got %s", found.Username)
	}

	// Test FindByUsername
	found, err = repo.FindByUsername(ctx, "alice")
	if err != nil || found.ID != "user-1" {
		t.Errorf("failed FindByUsername")
	}

	// Test FindByEmail
	found, err = repo.FindByEmail(ctx, "alice@example.com")
	if err != nil || found.ID != "user-1" {
		t.Errorf("failed FindByEmail")
	}

	// Test Update
	u.Username = "alice2"
	if err := repo.Update(ctx, u); err != nil {
		t.Fatalf("unexpected error on Update: %v", err)
	}

	// Test List
	list, err := repo.List(ctx, 0, 10)
	if err != nil || len(list) != 1 {
		t.Errorf("failed List")
	}

	// Test Delete
	if err := repo.Delete(ctx, "user-1"); err != nil {
		t.Fatalf("unexpected error on Delete: %v", err)
	}

	_, err = repo.FindByID(ctx, "user-1")
	if !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got: %v", err)
	}
}

func TestRoleRepository(t *testing.T) {
	repo := memory.NewRoleRepository()
	ctx := context.Background()

	role := &domain.Role{
		ID:   "role-1",
		Name: "admin",
	}

	if err := repo.Create(ctx, role); err != nil {
		t.Fatalf("Create role failed: %v", err)
	}

	// Conflict
	if err := repo.Create(ctx, role); !errors.Is(err, repository.ErrConflict) {
		t.Fatalf("expected conflict, got: %v", err)
	}

	r, err := repo.FindByID(ctx, "role-1")
	if err != nil || r.Name != "admin" {
		t.Fatalf("FindByID role failed")
	}

	r, err = repo.FindByName(ctx, "admin")
	if err != nil || r.ID != "role-1" {
		t.Fatalf("FindByName role failed")
	}

	role.Name = "superadmin"
	if err := repo.Update(ctx, role); err != nil {
		t.Fatalf("Update role failed")
	}

	list, _ := repo.List(ctx)
	if len(list) != 1 {
		t.Fatalf("List roles failed")
	}

	if err := repo.Delete(ctx, "role-1"); err != nil {
		t.Fatalf("Delete role failed")
	}
}

func TestTokenRepository(t *testing.T) {
	repo := memory.NewTokenRepository()
	ctx := context.Background()

	now := time.Now()
	tok := &domain.RefreshToken{
		ID:        "token-1",
		UserID:    "user-1",
		ExpiresAt: now.Add(time.Hour),
		Revoked:   false,
	}

	if err := repo.Create(ctx, tok); err != nil {
		t.Fatalf("Create token failed: %v", err)
	}

	found, err := repo.FindByID(ctx, "token-1")
	if err != nil || found.UserID != "user-1" {
		t.Fatalf("FindByID token failed")
	}

	list, err := repo.FindByUserID(ctx, "user-1")
	if err != nil || len(list) != 1 {
		t.Fatalf("FindByUserID failed")
	}

	// Revoke
	if err := repo.Revoke(ctx, "token-1"); err != nil {
		t.Fatalf("Revoke failed")
	}
	found, _ = repo.FindByID(ctx, "token-1")
	if !found.Revoked {
		t.Fatalf("Expected token to be revoked")
	}

	// DeleteExpired
	if err := repo.DeleteExpired(ctx); err != nil {
		t.Fatalf("DeleteExpired failed")
	}
	_, err = repo.FindByID(ctx, "token-1")
	if !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("Expected revoked token to be deleted, got: %v", err)
	}
}
