// Package sqlite provides a pure Go, CGO-free SQLite implementation of
// the repository interfaces.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite" // register modernc sqlite driver

	"github.com/arthurgray2k/goAuth/internal/domain"
	"github.com/arthurgray2k/goAuth/internal/repository"
)

// UserRepository implements repository.UserRepository using SQLite.
type UserRepository struct {
	db *sql.DB
}

// TokenRepository implements repository.TokenRepository using SQLite.
type TokenRepository struct {
	db *sql.DB
}

// NewRepository opens a SQLite database connection and runs migrations.
// It returns a UserRepository, a TokenRepository, a close function, and any error.
func NewRepository(dsn string) (*UserRepository, *TokenRepository, func() error, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sqlite: open failed: %w", err)
	}

	// Enable WAL mode and foreign keys.
	if _, err := db.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;"); err != nil {
		db.Close()
		return nil, nil, nil, fmt.Errorf("sqlite: pragma setup failed: %w", err)
	}

	if err := migrate(db); err != nil {
		db.Close()
		return nil, nil, nil, fmt.Errorf("sqlite: migrations failed: %w", err)
	}

	return &UserRepository{db: db}, &TokenRepository{db: db}, db.Close, nil
}

func migrate(db *sql.DB) error {
	const usersSchema = `
	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT UNIQUE NOT NULL,
		email TEXT UNIQUE NOT NULL,
		pass_hash TEXT NOT NULL,
		roles TEXT NOT NULL,
		active INTEGER NOT NULL DEFAULT 1,
		locked INTEGER NOT NULL DEFAULT 0,
		failed_attempts INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
	CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
	`

	const tokensSchema = `
	CREATE TABLE IF NOT EXISTS refresh_tokens (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		token_hash TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		revoked INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_tokens_user_id ON refresh_tokens(user_id);
	`

	if _, err := db.Exec(usersSchema); err != nil {
		return err
	}
	if _, err := db.Exec(tokensSchema); err != nil {
		return err
	}
	return nil
}

// ---- UserRepository ----

func (r *UserRepository) Create(ctx context.Context, user *domain.User) error {
	rolesJSON, err := json.Marshal(user.Roles)
	if err != nil {
		return fmt.Errorf("sqlite: marshal roles: %w", err)
	}

	query := `
	INSERT INTO users (id, username, email, pass_hash, roles, active, locked, failed_attempts, created_at, updated_at)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	active := 0
	if user.Active {
		active = 1
	}
	locked := 0
	if user.Locked {
		locked = 1
	}

	_, err = r.db.ExecContext(ctx, query,
		user.ID,
		user.Username,
		user.Email,
		user.PassHash,
		string(rolesJSON),
		active,
		locked,
		user.FailedAttempts,
		user.CreatedAt.Format(time.RFC3339),
		user.UpdatedAt.Format(time.RFC3339),
	)

	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return repository.ErrConflict
		}
		return fmt.Errorf("sqlite: insert user failed: %w", err)
	}
	return nil
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (*domain.User, error) {
	query := `SELECT id, username, email, pass_hash, roles, active, locked, failed_attempts, created_at, updated_at FROM users WHERE id = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, query, id))
}

func (r *UserRepository) FindByUsername(ctx context.Context, username string) (*domain.User, error) {
	query := `SELECT id, username, email, pass_hash, roles, active, locked, failed_attempts, created_at, updated_at FROM users WHERE username = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, query, username))
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	query := `SELECT id, username, email, pass_hash, roles, active, locked, failed_attempts, created_at, updated_at FROM users WHERE email = ?`
	return r.scanUser(r.db.QueryRowContext(ctx, query, email))
}

func (r *UserRepository) Update(ctx context.Context, user *domain.User) error {
	rolesJSON, err := json.Marshal(user.Roles)
	if err != nil {
		return fmt.Errorf("sqlite: marshal roles: %w", err)
	}

	query := `
	UPDATE users 
	SET username = ?, email = ?, pass_hash = ?, roles = ?, active = ?, locked = ?, failed_attempts = ?, updated_at = ?
	WHERE id = ?`

	active := 0
	if user.Active {
		active = 1
	}
	locked := 0
	if user.Locked {
		locked = 1
	}

	res, err := r.db.ExecContext(ctx, query,
		user.Username,
		user.Email,
		user.PassHash,
		string(rolesJSON),
		active,
		locked,
		user.FailedAttempts,
		user.UpdatedAt.Format(time.RFC3339),
		user.ID,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return repository.ErrConflict
		}
		return fmt.Errorf("sqlite: update user failed: %w", err)
	}

	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *UserRepository) Delete(ctx context.Context, id string) error {
	query := `DELETE FROM users WHERE id = ?`
	res, err := r.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("sqlite: delete user failed: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *UserRepository) List(ctx context.Context, offset, limit int) ([]*domain.User, error) {
	query := `SELECT id, username, email, pass_hash, roles, active, locked, failed_attempts, created_at, updated_at FROM users LIMIT ? OFFSET ?`
	rows, err := r.db.QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query list users: %w", err)
	}
	defer rows.Close()

	var users []*domain.User
	for rows.Next() {
		var u domain.User
		var rolesStr, createdStr, updatedStr string
		var activeInt, lockedInt int

		err := rows.Scan(
			&u.ID,
			&u.Username,
			&u.Email,
			&u.PassHash,
			&rolesStr,
			&activeInt,
			&lockedInt,
			&u.FailedAttempts,
			&createdStr,
			&updatedStr,
		)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan user: %w", err)
		}

		u.Active = activeInt == 1
		u.Locked = lockedInt == 1

		if err := json.Unmarshal([]byte(rolesStr), &u.Roles); err != nil {
			return nil, fmt.Errorf("sqlite: unmarshal roles: %w", err)
		}
		u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		u.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)

		users = append(users, &u)
	}
	return users, nil
}

func (r *UserRepository) scanUser(row *sql.Row) (*domain.User, error) {
	var u domain.User
	var rolesStr, createdStr, updatedStr string
	var activeInt, lockedInt int

	err := row.Scan(
		&u.ID,
		&u.Username,
		&u.Email,
		&u.PassHash,
		&rolesStr,
		&activeInt,
		&lockedInt,
		&u.FailedAttempts,
		&createdStr,
		&updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, repository.ErrNotFound
		}
		return nil, fmt.Errorf("sqlite: scan user: %w", err)
	}

	u.Active = activeInt == 1
	u.Locked = lockedInt == 1

	if err := json.Unmarshal([]byte(rolesStr), &u.Roles); err != nil {
		return nil, fmt.Errorf("sqlite: unmarshal roles: %w", err)
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)

	return &u, nil
}

// ---- TokenRepository ----

func (r *TokenRepository) Create(ctx context.Context, token *domain.RefreshToken) error {
	query := `
	INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, revoked, created_at)
	VALUES (?, ?, ?, ?, ?, ?)`

	revoked := 0
	if token.Revoked {
		revoked = 1
	}

	_, err := r.db.ExecContext(ctx, query,
		token.ID,
		token.UserID,
		token.TokenHash,
		token.ExpiresAt.Format(time.RFC3339),
		revoked,
		token.CreatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("sqlite: insert token failed: %w", err)
	}
	return nil
}

func (r *TokenRepository) FindByID(ctx context.Context, id string) (*domain.RefreshToken, error) {
	query := `SELECT id, user_id, token_hash, expires_at, revoked, created_at FROM refresh_tokens WHERE id = ?`
	row := r.db.QueryRowContext(ctx, query, id)

	var t domain.RefreshToken
	var expiresStr, createdStr string
	var revokedInt int

	err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &expiresStr, &revokedInt, &createdStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, repository.ErrNotFound
		}
		return nil, fmt.Errorf("sqlite: scan token: %w", err)
	}

	t.Revoked = revokedInt == 1
	t.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
	t.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)

	return &t, nil
}

func (r *TokenRepository) FindByUserID(ctx context.Context, userID string) ([]*domain.RefreshToken, error) {
	query := `SELECT id, user_id, token_hash, expires_at, revoked, created_at FROM refresh_tokens WHERE user_id = ?`
	rows, err := r.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: query user tokens: %w", err)
	}
	defer rows.Close()

	var tokens []*domain.RefreshToken
	for rows.Next() {
		var t domain.RefreshToken
		var expiresStr, createdStr string
		var revokedInt int

		if err := rows.Scan(&t.ID, &t.UserID, &t.TokenHash, &expiresStr, &revokedInt, &createdStr); err != nil {
			return nil, err
		}

		t.Revoked = revokedInt == 1
		t.ExpiresAt, _ = time.Parse(time.RFC3339, expiresStr)
		t.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)

		tokens = append(tokens, &t)
	}
	return tokens, nil
}

func (r *TokenRepository) Revoke(ctx context.Context, id string) error {
	query := `UPDATE refresh_tokens SET revoked = 1 WHERE id = ?`
	res, err := r.db.ExecContext(ctx, query, id)
	if err != nil {
		return fmt.Errorf("sqlite: revoke token: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return repository.ErrNotFound
	}
	return nil
}

func (r *TokenRepository) RevokeAllForUser(ctx context.Context, userID string) error {
	query := `UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?`
	_, err := r.db.ExecContext(ctx, query, userID)
	if err != nil {
		return fmt.Errorf("sqlite: revoke all user tokens: %w", err)
	}
	return nil
}

func (r *TokenRepository) DeleteExpired(ctx context.Context) error {
	query := `DELETE FROM refresh_tokens WHERE revoked = 1 OR datetime(expires_at) < datetime(?)`
	_, err := r.db.ExecContext(ctx, query, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("sqlite: prune expired tokens: %w", err)
	}
	return nil
}
