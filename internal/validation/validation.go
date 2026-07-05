// Package validation provides input validation for goAuth request payloads.
// It is independent of any HTTP framework and returns structured errors
// that can be rendered by any transport layer.
package validation

import (
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"unicode"
)

// FieldError describes a validation failure for a specific field.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (e FieldError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ValidationError is returned when one or more fields fail validation.
type ValidationError struct {
	Errors []FieldError `json:"errors"`
}

func (e *ValidationError) Error() string {
	msgs := make([]string, len(e.Errors))
	for i, fe := range e.Errors {
		msgs[i] = fe.Error()
	}
	return "validation failed: " + strings.Join(msgs, "; ")
}

// IsValidationError reports whether err is a *ValidationError.
func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

// RegisterRequest holds the validated input for user registration.
type RegisterRequest struct {
	Username string
	Email    string
	Password string
}

// ValidateRegister validates a registration payload and returns a *ValidationError
// if any field is invalid, or nil on success.
func ValidateRegister(username, email, password string) (*RegisterRequest, error) {
	var errs []FieldError

	if err := validateUsername(username); err != nil {
		errs = append(errs, FieldError{Field: "username", Message: err.Error()})
	}
	if err := validateEmail(email); err != nil {
		errs = append(errs, FieldError{Field: "email", Message: err.Error()})
	}
	if err := validatePassword(password); err != nil {
		errs = append(errs, FieldError{Field: "password", Message: err.Error()})
	}

	if len(errs) > 0 {
		return nil, &ValidationError{Errors: errs}
	}

	return &RegisterRequest{
		Username: strings.TrimSpace(username),
		Email:    strings.ToLower(strings.TrimSpace(email)),
		Password: password,
	}, nil
}

// LoginRequest holds the validated input for login.
type LoginRequest struct {
	Identity string
	Password string
}

// ValidateLogin validates a login payload and returns a *ValidationError if invalid.
func ValidateLogin(identity, password string) (*LoginRequest, error) {
	var errs []FieldError

	if strings.TrimSpace(identity) == "" {
		errs = append(errs, FieldError{Field: "identity", Message: "identity (email or username) is required"})
	}
	if password == "" {
		errs = append(errs, FieldError{Field: "password", Message: "password is required"})
	}

	if len(errs) > 0 {
		return nil, &ValidationError{Errors: errs}
	}

	return &LoginRequest{
		Identity: strings.TrimSpace(identity),
		Password: password,
	}, nil
}

// RefreshRequest holds the validated input for token refresh.
type RefreshRequest struct {
	TokenID string
	Token   string
}

// ValidateRefresh validates a refresh token payload.
func ValidateRefresh(tokenID, token string) (*RefreshRequest, error) {
	var errs []FieldError

	if strings.TrimSpace(tokenID) == "" {
		errs = append(errs, FieldError{Field: "token_id", Message: "token_id is required"})
	}
	if strings.TrimSpace(token) == "" {
		errs = append(errs, FieldError{Field: "token", Message: "token is required"})
	}

	if len(errs) > 0 {
		return nil, &ValidationError{Errors: errs}
	}

	return &RefreshRequest{TokenID: tokenID, Token: token}, nil
}

// --- private validators ---

func validateUsername(u string) error {
	u = strings.TrimSpace(u)
	if u == "" {
		return errors.New("username is required")
	}
	if len(u) < 3 {
		return errors.New("username must be at least 3 characters")
	}
	if len(u) > 32 {
		return errors.New("username must not exceed 32 characters")
	}
	for _, r := range u {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '-' {
			return errors.New("username may only contain letters, digits, underscores, and hyphens")
		}
	}
	return nil
}

func validateEmail(e string) error {
	e = strings.TrimSpace(e)
	if e == "" {
		return errors.New("email is required")
	}
	if _, err := mail.ParseAddress(e); err != nil {
		return errors.New("email address is invalid")
	}
	return nil
}

func validatePassword(p string) error {
	if p == "" {
		return errors.New("password is required")
	}
	if len(p) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	if len(p) > 128 {
		return errors.New("password must not exceed 128 characters")
	}
	return nil
}
