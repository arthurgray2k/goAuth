# goAuth Usage Guide

This document provides practical examples for consuming `goAuth` at every layer of the stack.

## 1. Using the Go Library

The `pkg/auth` package exposes a clean API for incorporating authentication primitives into your own Go projects.

### Initialization

```go
package main

import (
	"log"

	"github.com/arthurgray2k/goAuth/pkg/auth"
)

func main() {
	config := auth.Config{
		JWTSecret:        "your-very-secure-256-bit-secret",
		JWTIssuer:        "goAuth-Issuer",
		JWTAudience:      "goAuth-Audience",
		AccessExpiryMin:  15,
		RefreshExpiryMin: 1440, // 24 hours
	}

	authLib := auth.New(config)
	// You can now use authLib throughout your application.
}
```

### Password Hashing and Verification

`goAuth` uses Argon2id by default to hash passwords securely.

```go
// Hashing a password (e.g., during registration)
hash, err := authLib.HashPassword("user-password-123!")
if err != nil {
	log.Fatalf("Hash error: %v", err)
}

// Verifying a password (e.g., during login)
err = authLib.VerifyPassword("user-password-123!", hash)
if err != nil {
    // Expected err == auth.ErrMismatchedHash
	log.Println("Invalid credentials")
}
```

### Issuing and Validating Tokens

Tokens can embed User IDs and Roles, making authorization seamless for downstream services.

```go
// Generate a token for a user with the 'admin' role
token, err := authLib.GenerateAccessToken("user-uuid-1", []string{"admin", "user"})

// Validate an incoming token
claims, err := authLib.ValidateToken(token)
if err != nil {
	log.Fatalf("Invalid token: %v", err)
}

log.Printf("Authenticated User ID: %s", claims.UserID)
```

### Role-Based Authorization

```go
// Enforce that the user has the 'admin' role
err = authLib.Authorize(claims.Roles, "admin")
if err != nil {
    // Expected err == auth.ErrUnauthorized
	log.Println("Access denied")
}
```

## 2. Using the Application Service Layer

The `internal/service` package orchestrates the auth library and repositories for real workflows. Build your HTTP handlers or CLI commands on top of this layer.

### Setup with In-Memory Storage (for testing/development)

```go
import (
    "github.com/arthurgray2k/goAuth/internal/repository/memory"
    "github.com/arthurgray2k/goAuth/internal/service"
    "github.com/arthurgray2k/goAuth/pkg/auth"
)

authLib := auth.New(auth.Config{...})

svc := service.NewAuthService(service.Config{
    Auth:          authLib,
    Users:         memory.NewUserRepository(),
    Tokens:        memory.NewTokenRepository(),
    RefreshExpiry: 24 * time.Hour,
})
```

### Registering a User

```go
user, err := svc.Register(ctx, service.RegisterRequest{
    Username: "alice",
    Email:    "alice@example.com",
    Password: "SecurePass123!",
})
// user.ID, user.Roles, user.CreatedAt are all populated
```

### Logging In (Email or Username)

```go
pair, err := svc.Login(ctx, service.LoginRequest{
    Identity: "alice@example.com", // or "alice"
    Password: "SecurePass123!",
})
// pair.AccessToken  — short-lived JWT; send in Authorization header
// pair.RefreshToken — long-lived; store securely (e.g., HttpOnly cookie)
// pair.RefreshTokenID — UUID; store alongside RefreshToken for refresh calls
```

### Refreshing Tokens (Rotation)

```go
newPair, err := svc.Refresh(ctx, storedTokenID, storedRawToken)
// Old token is revoked; newPair contains fresh credentials
```

### Logging Out

```go
// Revoke a single session
err = svc.Logout(ctx, pair.RefreshTokenID)

// Revoke all sessions (e.g., password change)
err = svc.LogoutAll(ctx, userID)
```

### Error Handling

```go
switch {
case errors.Is(err, service.ErrInvalidCredentials):
    // 401 — wrong username/password
case errors.Is(err, service.ErrAccountLocked):
    // 403 — too many failed attempts
case errors.Is(err, service.ErrEmailTaken):
    // 409 — duplicate email
case errors.Is(err, service.ErrInvalidRefreshToken):
    // 401 — token expired, revoked, or tampered
}
```

## 3. HTTP REST API Endpoints

The HTTP service exposes a production-ready REST API. By default, it runs on port `8080` (or as configured). All request and response bodies use JSON.

### Success Response Envelope

Successful requests return a `200 OK` or `201 Created` status, wrapping the data inside a `data` key:
```json
{
  "data": {
    "status": "ok"
  }
}
```

### Error Response Envelope

Failed requests return an error message inside an `error` key:
```json
{
  "error": "invalid credentials"
}
```

### Health Check

**Request:**
```bash
curl -X GET http://localhost:8080/api/v1/health
```

**Response:**
```json
{
  "data": {
    "status": "ok"
  }
}
```

### User Registration

**Request:**
```bash
curl -X POST http://localhost:8080/api/v1/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "alice",
    "email": "alice@example.com",
    "password": "superSecurePassword123!"
  }'
```

**Response (201 Created):**
```json
{
  "data": {
    "id": "e0e29b13-d3a3-41bb-b5bf-7b1842cc9a2d",
    "username": "alice",
    "email": "alice@example.com",
    "roles": ["user"],
    "active": true,
    "created_at": "2026-07-05T01:26:00Z"
  }
}
```

### User Login

**Request:**
```bash
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "identity": "alice",
    "password": "superSecurePassword123!"
  }'
```

**Response (200 OK):**
```json
{
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
    "refresh_token_id": "a4d3e0b2-29bf-45e0-94d3-0abef4cc9a2d",
    "token_type": "Bearer"
  }
}
```

### Get Authenticated User Details

Requires a valid access token in the `Authorization: Bearer <token>` header.

**Request:**
```bash
curl -X GET http://localhost:8080/api/v1/users/me \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
```

**Response (200 OK):**
```json
{
  "data": {
    "user_id": "e0e29b13-d3a3-41bb-b5bf-7b1842cc9a2d",
    "roles": ["user"]
  }
}
```

### Token Refresh (Rotation)

Rotates the refresh token. The old refresh token ID is revoked, and a brand new token pair (plus a new refresh token ID) is issued.

**Request:**
```bash
curl -X POST http://localhost:8080/api/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "token_id": "a4d3e0b2-29bf-45e0-94d3-0abef4cc9a2d",
    "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
  }'
```

**Response (200 OK):**
```json
{
  "data": {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.new...",
    "refresh_token_id": "90e2b3c4-f5a1-432d-8e42-12ef54cba02d",
    "token_type": "Bearer"
  }
}
```

### Logout

Revokes the refresh token.

**Request:**
```bash
curl -X POST http://localhost:8080/api/v1/auth/logout \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token_id": "90e2b3c4-f5a1-432d-8e42-12ef54cba02d"
  }'
```

**Response (200 OK):**
```json
{
  "message": "logged out successfully"
}
```

## 4. Administrative CLI Commands

The `goAuth` CLI connects directly to the database defined in your configuration file, bypassing the HTTP layer. This is useful for administration, bootstrapping, and recovery.

### Building the CLI

```bash
go build -o goAuth ./cmd/goAuth
```

### Configuration

You can specify the configuration file using the `--config` flag (or `-c`), or place a `config.yaml` in the `./configs` directory.

### User Management

**Create a new user:**
```bash
./goAuth create-user --username admin --email admin@example.com --password "SecurePass1!" --roles admin,user -c config.yaml
```

**Reset a user's password:**
*(This also unlocks the account if it was locked due to brute force and revokes all active sessions)*
```bash
./goAuth reset-password admin --password "NewSecurePass2!" -c config.yaml
```

**Grant a role to a user:**
```bash
./goAuth grant-role admin superadmin -c config.yaml
```

**Delete a user:**
```bash
./goAuth delete-user admin -c config.yaml
```

### JWT Tools

**Generate a random 32-byte secret key:**
```bash
./goAuth generate-key
```

**Generate a JWT for testing:**
```bash
./goAuth generate-token --user-id 12345 --roles admin,user -c config.yaml
```

**Verify a JWT and view claims:**
```bash
./goAuth verify-token --token "YOUR_JWT_STRING" -c config.yaml
```

### Server

**Start the HTTP server:**
```bash
./goAuth server -c config.yaml
```

