package cmd

import (
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/arthurgray2k/goAuth/internal/config"
	"github.com/arthurgray2k/goAuth/internal/password"
	"github.com/arthurgray2k/goAuth/internal/repository"
	"github.com/arthurgray2k/goAuth/internal/repository/memory"
	"github.com/arthurgray2k/goAuth/internal/repository/sqlite"
	"github.com/arthurgray2k/goAuth/internal/service"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

// AppContext holds the initialized components of the application.
type AppContext struct {
	Config      *config.Config
	Logger      *slog.Logger
	AuthLib     auth.Auth
	AuthService service.AuthService
	UserRepo    repository.UserRepository
	TokenRepo   repository.TokenRepository
	
	// Close is a func to clean up resources (e.g. closing DB connections)
	Close func() error
}

// setupApp initializes configuration, logger, repos, and the service.
func setupApp() (*AppContext, error) {
	// 1. Configuration
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}

	// 2. Logger
	logger := buildLogger(cfg.Log)

	// 3. Auth Library
	argon2Cfg := password.Argon2Config{
		Time:    cfg.Password.Argon2Time,
		Memory:  cfg.Password.Argon2Memory,
		Threads: cfg.Password.Argon2Threads,
		KeyLen:  32,
		SaltLen: 16,
	}

	authLib := auth.New(auth.Config{
		JWTSecret:        cfg.Auth.JWTSecret,
		JWTIssuer:        cfg.Auth.JWTIssuer,
		JWTAudience:      cfg.Auth.JWTAudience,
		AccessExpiryMin:  cfg.Auth.AccessExpiryMin,
		RefreshExpiryMin: cfg.Auth.RefreshExpiryMin,
		Argon2Config:     &argon2Cfg,
	})

	// 4. Repositories
	var userRepo repository.UserRepository
	var tokenRepo repository.TokenRepository
	var closeFunc func() error = func() error { return nil }

	switch cfg.Database.Driver {
	case "sqlite":
		dsn := cfg.Database.DSN
		if dsn == "" {
			dsn = "goauth.db" // default fallback
		}
		uRepo, tRepo, closeDB, err := sqlite.NewRepository(dsn)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize sqlite: %w", err)
		}
		userRepo = uRepo
		tokenRepo = tRepo
		closeFunc = closeDB
	case "memory":
		userRepo = memory.NewUserRepository()
		tokenRepo = memory.NewTokenRepository()
	default:
		return nil, fmt.Errorf("unsupported database driver: %s", cfg.Database.Driver)
	}

	// 5. Service
	authSvc := service.NewAuthService(service.Config{
		Auth:          authLib,
		Users:         userRepo,
		Tokens:        tokenRepo,
		Logger:        logger,
		RefreshExpiry: time.Duration(cfg.Auth.RefreshExpiryMin) * time.Minute,
	})

	return &AppContext{
		Config:      &cfg,
		Logger:      logger,
		AuthLib:     authLib,
		AuthService: authSvc,
		UserRepo:    userRepo,
		TokenRepo:   tokenRepo,
		Close:       closeFunc,
	}, nil
}

func buildLogger(cfg config.LogConfig) *slog.Logger {
	var level slog.Level
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: level}

	if cfg.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
