# goAuth

`goAuth` is a production-quality authentication and authorization platform built in Go. It is designed to be highly secure, modular, and extensible, providing three core deliverables:

1. A **Reusable Go Library** for embedding secure authentication inside other Go projects.
2. A **Standalone Authentication HTTP Service** providing a production-ready REST API.
3. A **Command-Line Interface (CLI)** for powerful administrative management.

## Features

### Core Library (`pkg/auth`)
* **Password Hashing:** Argon2id (default) with bcrypt fallback — constant-time verification.
* **JSON Web Tokens:** Configurable Access and Refresh token issuance and validation.
* **Role-Based Access Control:** Enforces required roles extracted from JWT claims.

### Domain & Service Layer
* **User Domain Model:** Tracks ID, username, email, hashed password, roles, and account state.
* **Refresh Token Records:** Stored as SHA-256 hashes — raw tokens never touch the database.
* **Repository Abstraction:** Storage interfaces with a pure-Go SQLite implementation (`modernc.org/sqlite`) and thread-safe in-memory fallback.
* **AuthService Workflows:**
  - Registration with duplicate detection.
  - Login by email **or** username with brute-force protection (auto-lock after 5 failures).
  - Refresh token rotation — old tokens are revoked on refresh.
  - Replay attack mitigation — hash mismatch triggers full session revocation.
  - Logout (single session) and LogoutAll (all sessions).

### HTTP API (`internal/api`)
* **RESTful Endpoints:** `/auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout`, `/auth/logout-all`.
* **Standard Middleware:** Request logging, structured error handling, token validation, and CORS support.

### Administrative CLI (`cmd/goAuth`)
* Built with Cobra, providing robust commands for managing the auth system.
* Run the HTTP server (`goAuth server`).
* Manage users (`goAuth create-user`, `goAuth delete-user`, `goAuth reset-password`, `goAuth grant-role`).
* Tools for JWT (`goAuth generate-token`, `goAuth verify-token`, `goAuth generate-key`).

## Installation

```bash
# Get the library
go get github.com/arthurgray2k/goAuth/pkg/auth

# Or install the CLI/Server binary
go install github.com/arthurgray2k/goAuth/cmd/goAuth@latest
```

## Project Structure

```text
goAuth/
├── cmd/
│   └── goAuth/            # CLI and HTTP Server entrypoint
├── internal/
│   ├── api/               # HTTP Handlers, Routers, Middleware
│   ├── config/            # YAML/JSON configuration loader
│   ├── domain/            # Core business entities (User, RefreshToken)
│   ├── jwt/               # JWT generation and validation
│   ├── password/          # Argon2id and bcrypt hashing
│   ├── repository/        # Storage interfaces
│   │   ├── memory/        # Thread-safe in-memory implementation
│   │   └── sqlite/        # SQLite implementation (pure-Go)
│   └── service/           # Application service layer (AuthService)
├── pkg/
│   └── auth/              # Public library API
├── .specs/                # Architecture and design specifications
├── go.mod
├── README.md
└── USAGE.md
```

## Security Model

* Passwords are **never** stored in plaintext — Argon2id with a random salt.
* Refresh tokens are stored as SHA-256 hashes; raw tokens are only ever in memory.
* Account lockout activates after 5 consecutive failed login attempts.
* Token rotation means each refresh produces a new token and revokes the old one.
* Hash mismatches on refresh signal potential theft and revoke all sessions for the user.
* Admin operations bypass HTTP entirely by accessing the storage repository directly via CLI.

## Documentation

* [Usage Guide](USAGE.md) — Practical examples for consuming `goAuth` and using the CLI.
* [Specifications](.specs/) — Detailed design documents.

## License
MIT License
