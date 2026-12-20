package middlewares

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	brconfig "github.com/basktre/api-gateway/pkg/config"
	"github.com/gin-gonic/gin"
	"google.golang.org/api/idtoken"
)

func TestAuthMiddlewareAcceptsSessionJWTWithoutGoogleClientID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	withFixedSessionClock(t, time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC))
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	t.Setenv("GOOGLE_CLIENT_ID", "")

	token, _, err := MintSessionJWT(99, "otp@example.com", "OTP User")
	if err != nil {
		t.Fatal(err)
	}

	var gotUserID, gotEmail, gotName string
	var hasSub bool
	engine := gin.New()
	engine.GET("/protected", func(c *gin.Context) {
		// Ensure stale forward_user_sub is cleared when session JWT succeeds.
		c.Set(ContextForwardUserSub, "stale-sub")
		c.Next()
	}, AuthMiddleware(), func(c *gin.Context) {
		gotUserID = c.GetString(ContextForwardUserID)
		gotEmail = c.GetString(ContextForwardUserEmail)
		gotName = c.GetString(ContextForwardUserName)
		_, hasSub = c.Get(ContextForwardUserSub)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
	}
	if gotUserID != "99" || gotEmail != "otp@example.com" || gotName != "OTP User" {
		t.Fatalf("unexpected context identity: id=%q email=%q name=%q", gotUserID, gotEmail, gotName)
	}
	if hasSub {
		t.Fatal("forward_user_sub must not be set for session JWT auth")
	}
}

func TestAuthMiddlewareFallsBackToGoogleIDToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	t.Setenv("GOOGLE_CLIENT_ID", "test-client-id")

	prevValidate := validateGoogleIDToken
	validateGoogleIDToken = func(_ context.Context, token, audience string) (*idtoken.Payload, error) {
		if token != "google-token" || audience != "test-client-id" {
			return nil, errors.New("unexpected token or audience")
		}
		return &idtoken.Payload{
			Issuer:  "https://accounts.google.com",
			Subject: "google-sub-123",
			Claims: map[string]interface{}{
				"email":          "google@example.com",
				"email_verified": true,
				"name":           "Google User",
			},
		}, nil
	}
	t.Cleanup(func() { validateGoogleIDToken = prevValidate })

	var gotSub, gotEmail, gotName string
	var hasUserID bool
	engine := gin.New()
	engine.GET("/protected", func(c *gin.Context) {
		c.Set(ContextForwardUserID, "stale-id")
		c.Next()
	}, AuthMiddleware(), func(c *gin.Context) {
		gotSub = c.GetString(ContextForwardUserSub)
		gotEmail = c.GetString(ContextForwardUserEmail)
		gotName = c.GetString(ContextForwardUserName)
		_, hasUserID = c.Get(ContextForwardUserID)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer google-token")
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
	}
	if gotSub != "google-sub-123" || gotEmail != "google@example.com" || gotName != "Google User" {
		t.Fatalf("unexpected context identity: sub=%q email=%q name=%q", gotSub, gotEmail, gotName)
	}
	if hasUserID {
		t.Fatal("forward_user_id must not be set for Google ID token auth")
	}
}

func TestAuthMiddlewareErrorSemantics(t *testing.T) {
	gin.SetMode(gin.TestMode)

	prevValidate := validateGoogleIDToken
	validateGoogleIDToken = func(_ context.Context, _ string, _ string) (*idtoken.Payload, error) {
		return nil, errors.New("invalid token")
	}
	t.Cleanup(func() { validateGoogleIDToken = prevValidate })

	engine := gin.New()
	engine.GET("/protected", AuthMiddleware(), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	tests := []struct {
		name           string
		jwtSecret      string
		googleClientID string
		authHeader     string
		wantStatus     int
	}{
		{"missing header", testJWTSecret, "cid", "", http.StatusUnauthorized},
		{"non-bearer header", testJWTSecret, "cid", "Basic abc", http.StatusUnauthorized},
		{"empty bearer token", testJWTSecret, "cid", "Bearer   ", http.StatusUnauthorized},
		{"invalid token with both configured", testJWTSecret, "cid", "Bearer bogus", http.StatusUnauthorized},
		{"invalid token with only jwt configured", testJWTSecret, "", "Bearer bogus", http.StatusUnauthorized},
		{"neither auth mechanism configured", "", "", "Bearer bogus", http.StatusInternalServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(sessionJWTSecretEnv, tc.jwtSecret)
			t.Setenv("GOOGLE_CLIENT_ID", tc.googleClientID)

			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			if tc.authHeader != "" {
				req.Header.Set("Authorization", tc.authHeader)
			}
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", resp.Code, tc.wantStatus, resp.Body.String())
			}
		})
	}
}

func TestGoogleAuthMiddlewareRejectsSessionJWT(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	t.Setenv("GOOGLE_CLIENT_ID", "test-client-id")

	prevValidate := validateGoogleIDToken
	validateGoogleIDToken = func(_ context.Context, _ string, _ string) (*idtoken.Payload, error) {
		return nil, errors.New("not a google id token")
	}
	t.Cleanup(func() { validateGoogleIDToken = prevValidate })

	token, _, err := MintSessionJWT(5, "otp@example.com", "OTP User")
	if err != nil {
		t.Fatal(err)
	}

	engine := gin.New()
	engine.POST("/api/v1/auth/google-login", GoogleAuthMiddleware(), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google-login", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body=%s", resp.Code, resp.Body.String())
	}
}

func TestGoogleAuthDisabledSkipsGoogleValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("AUTH_GOOGLE_ENABLED", "false")
	t.Setenv("GOOGLE_CLIENT_ID", "test-client-id")

	prevValidate := validateGoogleIDToken
	validateGoogleIDToken = func(_ context.Context, _ string, _ string) (*idtoken.Payload, error) {
		t.Fatal("validateGoogleIDToken must not be called when Google auth is disabled")
		return nil, nil
	}
	t.Cleanup(func() { validateGoogleIDToken = prevValidate })

	var markedExpected bool
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Next()
		markedExpected = c.GetBool(contextExpectedServiceUnavailable)
	})
	engine.POST("/api/v1/auth/google-login", GoogleAuthMiddleware(), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	engine.GET("/protected", AuthMiddleware(), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	// GoogleAuthMiddleware returns 503 immediately and marks it as expected.
	t.Setenv(sessionJWTSecretEnv, testJWTSecret)
	gReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google-login", nil)
	gReq.Header.Set("Authorization", "Bearer some-google-token")
	gResp := httptest.NewRecorder()
	engine.ServeHTTP(gResp, gReq)
	if gResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("google-login status = %d, want 503; body=%s", gResp.Code, gResp.Body.String())
	}
	if !markedExpected {
		t.Fatal("expected disabled GoogleAuthMiddleware 503 to mark expected_service_unavailable")
	}

	// GoogleAuthMiddleware also returns expected 503 when Authorization header is missing.
	markedExpected = false
	missingReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google-login", nil)
	missingResp := httptest.NewRecorder()
	engine.ServeHTTP(missingResp, missingReq)
	if missingResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("google-login missing header status = %d, want 503; body=%s", missingResp.Code, missingResp.Body.String())
	}
	if !markedExpected {
		t.Fatal("expected disabled GoogleAuthMiddleware missing-header 503 to mark expected_service_unavailable")
	}

	// AuthMiddleware still accepts valid session JWTs.
	token, _, err := MintSessionJWT(7, "otp@example.com", "OTP User")
	if err != nil {
		t.Fatal(err)
	}
	okReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	okReq.Header.Set("Authorization", "Bearer "+token)
	okResp := httptest.NewRecorder()
	engine.ServeHTTP(okResp, okReq)
	if okResp.Code != http.StatusOK {
		t.Fatalf("protected with session JWT status = %d, want 200; body=%s", okResp.Code, okResp.Body.String())
	}

	// AuthMiddleware returns 401 on non-JWT when session JWT is configured.
	badReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	badReq.Header.Set("Authorization", "Bearer some-google-token")
	badResp := httptest.NewRecorder()
	engine.ServeHTTP(badResp, badReq)
	if badResp.Code != http.StatusUnauthorized {
		t.Fatalf("protected with non-JWT (session configured) status = %d, want 401; body=%s", badResp.Code, badResp.Body.String())
	}

	// AuthMiddleware returns 503 on non-JWT when neither is available.
	t.Setenv(sessionJWTSecretEnv, "")
	unconfReq := httptest.NewRequest(http.MethodGet, "/protected", nil)
	unconfReq.Header.Set("Authorization", "Bearer some-google-token")
	unconfResp := httptest.NewRecorder()
	engine.ServeHTTP(unconfResp, unconfReq)
	if unconfResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("protected with non-JWT (session unconfigured) status = %d, want 503; body=%s", unconfResp.Code, unconfResp.Body.String())
	}
}

func TestResolveGoogleClientIDPrecedence(t *testing.T) {
	dir := t.TempDir()
	bothPath := filepath.Join(dir, "both.yaml")
	if err := os.WriteFile(bothPath, []byte(`
auth:
  google:
    client_id: "yaml-new"
google:
  clientID: "yaml-legacy"
`), 0600); err != nil {
		t.Fatal(err)
	}
	restore, err := brconfig.ReplaceForTest(bothPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restore)

	t.Setenv("GOOGLE_CLIENT_ID", "env-primary")
	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "env-new")
	t.Setenv("GOOGLE_CLIENTID", "env-legacy")
	if got := resolveGoogleClientID(); got != "env-primary" {
		t.Fatalf("got %q, want env-primary", got)
	}

	t.Setenv("GOOGLE_CLIENT_ID", "   ")
	if got := resolveGoogleClientID(); got != "env-new" {
		t.Fatalf("whitespace GOOGLE_CLIENT_ID shadowed AUTH_GOOGLE_CLIENT_ID: got %q, want env-new", got)
	}

	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "   ")
	if got := resolveGoogleClientID(); got != "yaml-new" {
		t.Fatalf("whitespace AUTH_GOOGLE_CLIENT_ID shadowed YAML auth.google.client_id: got %q, want yaml-new", got)
	}

	legacyPath := filepath.Join(dir, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte(`
google:
  clientID: "yaml-legacy"
`), 0600); err != nil {
		t.Fatal(err)
	}
	restoreLegacy, err := brconfig.ReplaceForTest(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreLegacy)

	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "   ")
	t.Setenv("GOOGLE_CLIENTID", "   ")
	if got := resolveGoogleClientID(); got != "yaml-legacy" {
		t.Fatalf("whitespace GOOGLE_CLIENTID shadowed YAML google.clientID: got %q, want yaml-legacy", got)
	}

	emptyPath := filepath.Join(dir, "empty.yaml")
	if err := os.WriteFile(emptyPath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restoreEmpty, err := brconfig.ReplaceForTest(emptyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreEmpty)

	t.Setenv("GOOGLE_CLIENT_ID", "")
	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "")
	t.Setenv("GOOGLE_CLIENTID", "")
	if got := resolveGoogleClientID(); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
}
