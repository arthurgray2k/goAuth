package config_test

import (
	"os"
	"testing"

	"github.com/arthurgray2k/goAuth/internal/config"
)

func TestDefaultConfig(t *testing.T) {
	cfg := config.Default()
	if cfg.Server.Port != 8080 {
		t.Errorf("expected default port 8080, got %d", cfg.Server.Port)
	}
	if cfg.Auth.JWTIssuer != "goAuth" {
		t.Errorf("expected default issuer goAuth, got %s", cfg.Auth.JWTIssuer)
	}
	if cfg.Database.Driver != "memory" {
		t.Errorf("expected default driver memory, got %s", cfg.Database.Driver)
	}
}

func TestAddress(t *testing.T) {
	cfg := config.ServerConfig{Host: "127.0.0.1", Port: 9090}
	if addr := cfg.Address(); addr != "127.0.0.1:9090" {
		t.Errorf("expected 127.0.0.1:9090, got %s", addr)
	}
}

func TestLoad_EnvOverride(t *testing.T) {
	os.Setenv("GOAUTH_SERVER_PORT", "9999")
	os.Setenv("GOAUTH_AUTH_JWT_SECRET", "super-secret-key-1234567890123456")
	defer os.Unsetenv("GOAUTH_SERVER_PORT")
	defer os.Unsetenv("GOAUTH_AUTH_JWT_SECRET")

	cfg, err := config.Load("")
	if err != nil {
		t.Fatalf("unexpected error loading config: %v", err)
	}

	if cfg.Server.Port != 9999 {
		t.Errorf("expected port 9999 from env, got %d", cfg.Server.Port)
	}
	if cfg.Auth.JWTSecret != "super-secret-key-1234567890123456" {
		t.Errorf("expected JWT secret from env")
	}
}

func TestValidate(t *testing.T) {
	cfg := config.Default()
	cfg.Auth.JWTSecret = "too-short"

	err := config.Validate(cfg)
	if err == nil {
		t.Error("expected validation error for short JWT secret")
	}

	cfg.Auth.JWTSecret = "this-is-a-valid-length-secret-12345"
	cfg.Database.Driver = "invalid-driver"
	err = config.Validate(cfg)
	if err == nil {
		t.Error("expected validation error for invalid driver")
	}
}
