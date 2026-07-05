package api_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/arthurgray2k/goAuth/internal/api"
	"github.com/arthurgray2k/goAuth/internal/middleware"
	"github.com/arthurgray2k/goAuth/internal/password"
	"github.com/arthurgray2k/goAuth/internal/repository/memory"
	"github.com/arthurgray2k/goAuth/internal/service"
	"github.com/arthurgray2k/goAuth/pkg/auth"
)

func newTestAPI() (http.Handler, auth.Auth) {
	testingArgon2 := &password.Argon2Config{
		Time:    1,
		Memory:  16 * 1024,
		Threads: 2,
		KeyLen:  16,
		SaltLen: 8,
	}

	authLib := auth.New(auth.Config{
		JWTSecret:        "test-secret-key-32-bytes-long!!!",
		JWTIssuer:        "goauth-test",
		JWTAudience:      "goauth-test-audience",
		AccessExpiryMin:  15,
		RefreshExpiryMin: 60,
		Argon2Config:     testingArgon2,
	})

	userRepo := memory.NewUserRepository()
	tokenRepo := memory.NewTokenRepository()

	authSvc := service.NewAuthService(service.Config{
		Auth:          authLib,
		Users:         userRepo,
		Tokens:        tokenRepo,
		Logger:        slog.Default(),
		RefreshExpiry: 24 * time.Hour,
	})

	corsCfg := middleware.CORSConfig{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders: []string{"Authorization", "Content-Type", "X-Request-ID"},
		MaxAge:         300,
	}

	handler := api.NewHandler(authSvc)
	router := api.NewRouter(handler, authLib, slog.Default(), corsCfg)
	return router, authLib
}

func TestHealthEndpoint(t *testing.T) {
	router, _ := newTestAPI()

	req, _ := http.NewRequest(http.MethodGet, "/api/v1/health", nil)
	rr := httptest.NewRecorder()

	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected status OK, got %d", rr.Code)
	}

	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	data, ok := body["data"].(map[string]any)
	if !ok || data["status"] != "ok" {
		t.Errorf("unexpected response body: %v", body)
	}
}

func TestRegisterAndLoginWorkflow(t *testing.T) {
	router, _ := newTestAPI()

	// 1. Register User
	regPayload := map[string]string{
		"username": "tester",
		"email":    "tester@example.com",
		"password": "strongPassword123!",
	}
	regBytes, _ := json.Marshal(regPayload)

	req, _ := http.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBytes))
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("register: expected status %d, got %d. body: %s", http.StatusCreated, rr.Code, rr.Body.String())
	}

	// 2. Login User
	loginPayload := map[string]string{
		"identity": "tester",
		"password": "strongPassword123!",
	}
	loginBytes, _ := json.Marshal(loginPayload)

	req, _ = http.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBytes))
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("login: expected status %d, got %d. body: %s", http.StatusOK, rr.Code, rr.Body.String())
	}

	var loginResp map[string]any
	json.Unmarshal(rr.Body.Bytes(), &loginResp)
	data := loginResp["data"].(map[string]any)

	accessToken, ok := data["access_token"].(string)
	if !ok || accessToken == "" {
		t.Fatalf("login response missing access token: %v", loginResp)
	}

	refreshToken, ok := data["refresh_token"].(string)
	if !ok || refreshToken == "" {
		t.Fatalf("login response missing refresh token: %v", loginResp)
	}

	refreshTokenID, ok := data["refresh_token_id"].(string)
	if !ok || refreshTokenID == "" {
		t.Fatalf("login response missing refresh token id: %v", loginResp)
	}

	// 3. Request protected /me endpoint
	req, _ = http.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("/me: expected status %d, got %d. body: %s", http.StatusOK, rr.Code, rr.Body.String())
	}

	var meResp map[string]any
	json.Unmarshal(rr.Body.Bytes(), &meResp)
	meData := meResp["data"].(map[string]any)

	roles, ok := meData["roles"].([]any)
	if !ok || len(roles) == 0 || roles[0] != "user" {
		t.Errorf("unexpected roles in /me: %v", meData)
	}

	// 4. Refresh Tokens
	refreshPayload := map[string]string{
		"token_id": refreshTokenID,
		"token":    refreshToken,
	}
	refreshBytes, _ := json.Marshal(refreshPayload)

	req, _ = http.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(refreshBytes))
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("refresh: expected status %d, got %d. body: %s", http.StatusOK, rr.Code, rr.Body.String())
	}

	var refreshResp map[string]any
	json.Unmarshal(rr.Body.Bytes(), &refreshResp)
	refData := refreshResp["data"].(map[string]any)

	newAccessToken, _ := refData["access_token"].(string)
	newRefreshTokenID, _ := refData["refresh_token_id"].(string)

	if newAccessToken == "" {
		t.Error("expected non-empty new access token")
	}

	if newRefreshTokenID == refreshTokenID {
		t.Error("expected refresh token ID to change on refresh")
	}

	// 5. Logout
	logoutPayload := map[string]string{
		"refresh_token_id": newRefreshTokenID,
	}
	logoutBytes, _ := json.Marshal(logoutPayload)

	req, _ = http.NewRequest(http.MethodPost, "/api/v1/auth/logout", bytes.NewReader(logoutBytes))
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("logout: expected status %d, got %d. body: %s", http.StatusOK, rr.Code, rr.Body.String())
	}

	// 6. Verify refresh after logout fails
	req, _ = http.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(refreshBytes))
	rr = httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d on post-logout refresh, got %d. body: %s", http.StatusUnauthorized, rr.Code, rr.Body.String())
	}
}

func TestUnauthenticatedRequest(t *testing.T) {
	router, _ := newTestAPI()

	req, _ := http.NewRequest(http.MethodGet, "/api/v1/users/me", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected status %d for unauthenticated request, got %d", http.StatusUnauthorized, rr.Code)
	}
}

func TestRecoveryFromPanic(t *testing.T) {
	router, _ := newTestAPI()

	// Insert a temporary panicking handler to test recovery middleware
	mux, ok := router.(interface {
		HandleFunc(string, func(http.ResponseWriter, *http.Request))
	})
	if ok {
		mux.HandleFunc("GET /api/v1/panic", func(w http.ResponseWriter, r *http.Request) {
			panic("something went critically wrong")
		})

		req, _ := http.NewRequest(http.MethodGet, "/api/v1/panic", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)

		if rr.Code != http.StatusInternalServerError {
			t.Errorf("expected status 500 on panic, got %d", rr.Code)
		}
	}
}
