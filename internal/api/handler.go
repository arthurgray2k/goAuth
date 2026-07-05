package api

import (
	"errors"
	"net/http"

	"github.com/arthurgray2k/goAuth/internal/domain"
	"github.com/arthurgray2k/goAuth/internal/middleware"
	"github.com/arthurgray2k/goAuth/internal/service"
	"github.com/arthurgray2k/goAuth/internal/validation"
)

// Handler holds the dependencies for all HTTP handlers.
type Handler struct {
	auth service.AuthService
}

// NewHandler creates a new Handler with the given service dependency.
func NewHandler(authSvc service.AuthService) *Handler {
	return &Handler{auth: authSvc}
}

// ---- Health ----

// Health handles GET /api/v1/health
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---- Auth ----

// registerRequest is the JSON body expected by POST /api/v1/auth/register.
type registerRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

// Register handles POST /api/v1/auth/register
func (h *Handler) Register(w http.ResponseWriter, r *http.Request) {
	var body registerRequest
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	req, err := validation.ValidateRegister(body.Username, body.Email, body.Password)
	if err != nil {
		var ve *validation.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"message": "validation failed",
				"errors":  ve.Errors,
			})
			return
		}
		writeError(w, http.StatusBadRequest, "invalid input")
		return
	}

	user, err := h.auth.Register(r.Context(), service.RegisterRequest{
		Username: req.Username,
		Email:    req.Email,
		Password: req.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrEmailTaken):
			writeError(w, http.StatusConflict, "email address is already registered")
		case errors.Is(err, service.ErrUsernameTaken):
			writeError(w, http.StatusConflict, "username is already taken")
		default:
			writeError(w, http.StatusInternalServerError, "registration failed")
		}
		return
	}

	writeJSON(w, http.StatusCreated, toUserView(user))
}

// loginRequest is the JSON body expected by POST /api/v1/auth/login.
type loginRequest struct {
	Identity string `json:"identity"`
	Password string `json:"password"`
}

// tokenResponse is the JSON body returned on a successful login or refresh.
type tokenResponse struct {
	AccessToken    string `json:"access_token"`
	RefreshToken   string `json:"refresh_token"`
	RefreshTokenID string `json:"refresh_token_id"`
	TokenType      string `json:"token_type"`
}

// Login handles POST /api/v1/auth/login
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var body loginRequest
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	req, err := validation.ValidateLogin(body.Identity, body.Password)
	if err != nil {
		var ve *validation.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"message": "validation failed",
				"errors":  ve.Errors,
			})
			return
		}
		writeError(w, http.StatusBadRequest, "invalid input")
		return
	}

	pair, err := h.auth.Login(r.Context(), service.LoginRequest{
		Identity: req.Identity,
		Password: req.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrInvalidCredentials):
			writeError(w, http.StatusUnauthorized, "invalid credentials")
		case errors.Is(err, service.ErrAccountLocked):
			writeError(w, http.StatusForbidden, "account is locked due to too many failed attempts")
		case errors.Is(err, service.ErrAccountDisabled):
			writeError(w, http.StatusForbidden, "account is disabled")
		default:
			writeError(w, http.StatusInternalServerError, "login failed")
		}
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:    pair.AccessToken,
		RefreshToken:   pair.RefreshToken,
		RefreshTokenID: pair.RefreshTokenID,
		TokenType:      "Bearer",
	})
}

// logoutRequest is the JSON body expected by POST /api/v1/auth/logout.
type logoutRequest struct {
	RefreshTokenID string `json:"refresh_token_id"`
}

// Logout handles POST /api/v1/auth/logout
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	var body logoutRequest
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := h.auth.Logout(r.Context(), body.RefreshTokenID); err != nil {
		writeError(w, http.StatusInternalServerError, "logout failed")
		return
	}

	writeMessage(w, http.StatusOK, "logged out successfully")
}

// refreshRequest is the JSON body expected by POST /api/v1/auth/refresh.
type refreshRequest struct {
	TokenID string `json:"token_id"`
	Token   string `json:"token"`
}

// Refresh handles POST /api/v1/auth/refresh
func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var body refreshRequest
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	req, err := validation.ValidateRefresh(body.TokenID, body.Token)
	if err != nil {
		var ve *validation.ValidationError
		if errors.As(err, &ve) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"message": "validation failed",
				"errors":  ve.Errors,
			})
			return
		}
		writeError(w, http.StatusBadRequest, "invalid input")
		return
	}

	pair, err := h.auth.Refresh(r.Context(), req.TokenID, req.Token)
	if err != nil {
		if errors.Is(err, service.ErrInvalidRefreshToken) {
			writeError(w, http.StatusUnauthorized, "invalid or expired refresh token")
			return
		}
		writeError(w, http.StatusInternalServerError, "token refresh failed")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:    pair.AccessToken,
		RefreshToken:   pair.RefreshToken,
		RefreshTokenID: pair.RefreshTokenID,
		TokenType:      "Bearer",
	})
}

// ---- Users ----

// Me handles GET /api/v1/users/me
func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFromContext(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": claims.UserID,
		"roles":   claims.Roles,
	})
}

// ---- view models ----

// userView is the safe JSON representation of a user. It never includes PassHash.
type userView struct {
	ID        string   `json:"id"`
	Username  string   `json:"username"`
	Email     string   `json:"email"`
	Roles     []string `json:"roles"`
	Active    bool     `json:"active"`
	CreatedAt string   `json:"created_at"`
}

// toUserView maps a domain.User to a userView for API responses.
func toUserView(u *domain.User) userView {
	return userView{
		ID:        u.ID,
		Username:  u.Username,
		Email:     u.Email,
		Roles:     u.Roles,
		Active:    u.Active,
		CreatedAt: u.CreatedAt.Format("2006-01-02T15:04:05Z"),
	}
}
