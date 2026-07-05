package password_test

import (
	"testing"

	"github.com/arthurgray2k/goAuth/internal/password"
)

func TestArgon2Hasher(t *testing.T) {
	config := password.Argon2Config{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 2,
		KeyLen:  16,
		SaltLen: 8,
	}
	hasher := password.NewArgon2Hasher(config)

	pass := "mySecretPassword123!"

	hash, err := hasher.Hash(pass)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	if err := hasher.Verify(pass, hash); err != nil {
		t.Fatalf("failed to verify correct password: %v", err)
	}

	if err := hasher.Verify("wrongPassword", hash); err == nil {
		t.Fatalf("expected error when verifying wrong password, got nil")
	}
}

func TestBcryptHasher(t *testing.T) {
	hasher := password.NewBcryptHasher(password.BcryptCostTesting)

	pass := "mySecretPassword123!"

	hash, err := hasher.Hash(pass)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	if err := hasher.Verify(pass, hash); err != nil {
		t.Fatalf("failed to verify correct password: %v", err)
	}

	if err := hasher.Verify("wrongPassword", hash); err == nil {
		t.Fatalf("expected error when verifying wrong password, got nil")
	}
}

func TestUniversalVerify(t *testing.T) {
	t.Run("Argon2id", func(t *testing.T) {
		hasher := password.NewArgon2Hasher(password.DefaultArgon2Config)
		pass := "universalArgon"
		hash, _ := hasher.Hash(pass)

		if err := password.UniversalVerify(pass, hash); err != nil {
			t.Fatalf("UniversalVerify failed for Argon2id: %v", err)
		}
	})

	t.Run("Bcrypt", func(t *testing.T) {
		hasher := password.NewBcryptHasher(password.BcryptCostTesting)
		pass := "universalBcrypt"
		hash, _ := hasher.Hash(pass)

		if err := password.UniversalVerify(pass, hash); err != nil {
			t.Fatalf("UniversalVerify failed for Bcrypt: %v", err)
		}
	})

	t.Run("Unsupported", func(t *testing.T) {
		hash := "$pbkdf2$hash"
		if err := password.UniversalVerify("pass", hash); err != password.ErrUnsupportedAlgorithm {
			t.Fatalf("expected ErrUnsupportedAlgorithm, got %v", err)
		}
	})
}
