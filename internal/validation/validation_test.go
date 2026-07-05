package validation_test

import (
	"strings"
	"testing"

	"github.com/arthurgray2k/goAuth/internal/validation"
)

func TestValidateRegister(t *testing.T) {
	tests := []struct {
		name     string
		username string
		email    string
		password string
		wantErr  bool
	}{
		{"valid", "alice", "alice@example.com", "Password123!", false},
		{"short username", "al", "alice@example.com", "Password123!", true},
		{"long username", strings.Repeat("a", 33), "alice@example.com", "Password123!", true},
		{"invalid chars username", "alice@2020", "alice@example.com", "Password123!", true},
		{"invalid email", "alice", "not-an-email", "Password123!", true},
		{"short password", "alice", "alice@example.com", "short", true},
		{"long password", "alice", "alice@example.com", strings.Repeat("p", 129), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validation.ValidateRegister(tc.username, tc.email, tc.password)
			if (err != nil) != tc.wantErr {
				t.Errorf("expected error: %v, got: %v", tc.wantErr, err)
			}
			if err != nil {
				if !validation.IsValidationError(err) {
					t.Errorf("expected ValidationError, got %T", err)
				}
				ve := err.(*validation.ValidationError)
				_ = ve.Error() // cover Error() methods
				if len(ve.Errors) == 0 {
					t.Error("expected FieldErrors but got none")
				}
			}
		})
	}
}

func TestValidateLogin(t *testing.T) {
	tests := []struct {
		name     string
		identity string
		password string
		wantErr  bool
	}{
		{"valid", "alice", "Password123!", false},
		{"empty identity", "", "Password123!", true},
		{"empty password", "alice", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validation.ValidateLogin(tc.identity, tc.password)
			if (err != nil) != tc.wantErr {
				t.Errorf("expected error: %v, got: %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateRefresh(t *testing.T) {
	tests := []struct {
		name    string
		tokenID string
		token   string
		wantErr bool
	}{
		{"valid", "uuid-1", "token-string", false},
		{"empty tokenID", "", "token-string", true},
		{"empty token", "uuid-1", "", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validation.ValidateRefresh(tc.tokenID, tc.token)
			if (err != nil) != tc.wantErr {
				t.Errorf("expected error: %v, got: %v", tc.wantErr, err)
			}
		})
	}
}
