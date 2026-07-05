// Package config provides structured configuration loading for goAuth.
// It supports YAML files and environment variable overrides.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the root configuration structure for the goAuth application.
type Config struct {
	Server   ServerConfig   `yaml:"server"   json:"server"`
	Auth     AuthConfig     `yaml:"auth"     json:"auth"`
	Password PasswordConfig `yaml:"password" json:"password"`
	Database DatabaseConfig `yaml:"database" json:"database"`
	CORS     CORSConfig     `yaml:"cors"     json:"cors"`
	Log      LogConfig      `yaml:"log"      json:"log"`
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	Host         string        `yaml:"host"          json:"host"`
	Port         int           `yaml:"port"          json:"port"`
	ReadTimeout  time.Duration `yaml:"read_timeout"  json:"read_timeout"`
	WriteTimeout time.Duration `yaml:"write_timeout" json:"write_timeout"`
	IdleTimeout  time.Duration `yaml:"idle_timeout"  json:"idle_timeout"`
}

// AuthConfig holds JWT and token settings.
type AuthConfig struct {
	JWTSecret        string `yaml:"jwt_secret"          json:"jwt_secret"`
	JWTIssuer        string `yaml:"jwt_issuer"          json:"jwt_issuer"`
	JWTAudience      string `yaml:"jwt_audience"        json:"jwt_audience"`
	AccessExpiryMin  int    `yaml:"access_expiry_min"   json:"access_expiry_min"`
	RefreshExpiryMin int    `yaml:"refresh_expiry_min"  json:"refresh_expiry_min"`
}

// PasswordConfig holds password hashing settings.
type PasswordConfig struct {
	Algorithm     string `yaml:"algorithm"      json:"algorithm"`
	Argon2Time    uint32 `yaml:"argon2_time"    json:"argon2_time"`
	Argon2Memory  uint32 `yaml:"argon2_memory"  json:"argon2_memory"`
	Argon2Threads uint8  `yaml:"argon2_threads" json:"argon2_threads"`
	BcryptCost    int    `yaml:"bcrypt_cost"    json:"bcrypt_cost"`
}

// DatabaseConfig holds storage backend settings.
type DatabaseConfig struct {
	Driver string `yaml:"driver" json:"driver"` // memory | sqlite | postgres
	DSN    string `yaml:"dsn"    json:"dsn"`
}

// CORSConfig holds Cross-Origin Resource Sharing settings.
type CORSConfig struct {
	AllowedOrigins []string `yaml:"allowed_origins" json:"allowed_origins"`
	AllowedMethods []string `yaml:"allowed_methods" json:"allowed_methods"`
	AllowedHeaders []string `yaml:"allowed_headers" json:"allowed_headers"`
	MaxAge         int      `yaml:"max_age"         json:"max_age"`
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level  string `yaml:"level"  json:"level"`  // debug | info | warn | error
	Format string `yaml:"format" json:"format"` // json | text
}

// Default returns a Config populated with production-safe defaults.
func Default() Config {
	return Config{
		Server: ServerConfig{
			Host:         "0.0.0.0",
			Port:         8080,
			ReadTimeout:  15 * time.Second,
			WriteTimeout: 15 * time.Second,
			IdleTimeout:  60 * time.Second,
		},
		Auth: AuthConfig{
			JWTIssuer:        "goAuth",
			JWTAudience:      "goAuth-clients",
			AccessExpiryMin:  15,
			RefreshExpiryMin: 1440,
		},
		Password: PasswordConfig{
			Algorithm:     "argon2id",
			Argon2Time:    1,
			Argon2Memory:  64 * 1024,
			Argon2Threads: 4,
			BcryptCost:    12,
		},
		Database: DatabaseConfig{
			Driver: "memory",
		},
		CORS: CORSConfig{
			AllowedOrigins: []string{"*"},
			AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
			AllowedHeaders: []string{"Authorization", "Content-Type", "X-Request-ID"},
			MaxAge:         300,
		},
		Log: LogConfig{
			Level:  "info",
			Format: "json",
		},
	}
}

// Load returns a Config loaded from the given file path, merged with
// environment variable overrides. If path is empty, defaults plus env
// overrides are returned.
func Load(path string) (Config, error) {
	cfg := Default()

	if path != "" {
		if err := loadFile(path, &cfg); err != nil {
			return cfg, fmt.Errorf("config: loading file %q: %w", path, err)
		}
	}

	applyEnv(&cfg)

	if err := Validate(cfg); err != nil {
		return cfg, err
	}

	return cfg, nil
}

// loadFile reads and parses a YAML or JSON config file into dst.
func loadFile(path string, dst *Config) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading file: %w", err)
	}

	if strings.HasSuffix(path, ".json") {
		return json.Unmarshal(data, dst)
	}
	return yaml.Unmarshal(data, dst)
}

// applyEnv overrides config fields from GOAUTH_* environment variables.
func applyEnv(cfg *Config) {
	if v := os.Getenv("GOAUTH_SERVER_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if v := os.Getenv("GOAUTH_SERVER_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.Server.Port = p
		}
	}
	if v := os.Getenv("GOAUTH_AUTH_JWT_SECRET"); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := os.Getenv("GOAUTH_AUTH_JWT_ISSUER"); v != "" {
		cfg.Auth.JWTIssuer = v
	}
	if v := os.Getenv("GOAUTH_AUTH_JWT_AUDIENCE"); v != "" {
		cfg.Auth.JWTAudience = v
	}
	if v := os.Getenv("GOAUTH_AUTH_ACCESS_EXPIRY_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Auth.AccessExpiryMin = n
		}
	}
	if v := os.Getenv("GOAUTH_AUTH_REFRESH_EXPIRY_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Auth.RefreshExpiryMin = n
		}
	}
	if v := os.Getenv("GOAUTH_DB_DRIVER"); v != "" {
		cfg.Database.Driver = v
	}
	if v := os.Getenv("GOAUTH_DB_DSN"); v != "" {
		cfg.Database.DSN = v
	}
	if v := os.Getenv("GOAUTH_LOG_LEVEL"); v != "" {
		cfg.Log.Level = v
	}
	if v := os.Getenv("GOAUTH_LOG_FORMAT"); v != "" {
		cfg.Log.Format = v
	}
}

// Validate checks that the configuration is valid and complete.
func Validate(cfg Config) error {
	if cfg.Auth.JWTSecret == "" {
		return fmt.Errorf("config: auth.jwt_secret must not be empty (set GOAUTH_AUTH_JWT_SECRET)")
	}
	if len(cfg.Auth.JWTSecret) < 32 {
		return fmt.Errorf("config: auth.jwt_secret must be at least 32 characters long")
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		return fmt.Errorf("config: server.port must be between 1 and 65535, got %d", cfg.Server.Port)
	}
	validDrivers := map[string]bool{"memory": true, "sqlite": true, "postgres": true}
	if !validDrivers[cfg.Database.Driver] {
		return fmt.Errorf("config: database.driver must be one of memory|sqlite|postgres, got %q", cfg.Database.Driver)
	}
	validAlgorithms := map[string]bool{"argon2id": true, "bcrypt": true}
	if !validAlgorithms[cfg.Password.Algorithm] {
		return fmt.Errorf("config: password.algorithm must be one of argon2id|bcrypt, got %q", cfg.Password.Algorithm)
	}
	return nil
}

// Address returns the "host:port" string for the server listener.
func (s ServerConfig) Address() string {
	return fmt.Sprintf("%s:%d", s.Host, s.Port)
}
