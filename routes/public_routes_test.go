package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestGoogleProtectedRoutesRequireBearerToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	PublicRoutes(engine)

	protectedRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/auth/google-login"},
		{http.MethodPost, "/api/v1/workspace"},
		{http.MethodGet, "/api/v1/workspace/user/1"},
		{http.MethodPut, "/api/v1/workspace/1"},
		{http.MethodDelete, "/api/v1/workspace/1"},
		{http.MethodPost, "/api/v1/workspace/1/api-key"},
		{http.MethodGet, "/api/v1/workspace/1/api-key"},
		{http.MethodPut, "/api/v1/workspace/1/api-key/2"},
		{http.MethodDelete, "/api/v1/workspace/1/api-key/2"},
		{http.MethodPut, "/api/v1/workspace/1/byok/credentials/openai"},
		{http.MethodGet, "/api/v1/workspace/1/byok/credentials"},
		{http.MethodDelete, "/api/v1/workspace/1/byok/credentials/openai"},
		{http.MethodGet, "/api/v1/workspace/1/fallbacks"},
		{http.MethodPut, "/api/v1/workspace/1/fallbacks/gpt-5"},
		{http.MethodDelete, "/api/v1/workspace/1/fallbacks/gpt-5"},
		{http.MethodGet, "/api/v1/wallet/1"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/usage"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/usage/daily"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/transactions"},
	}

	for _, rt := range protectedRoutes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d; body=%s", resp.Code, http.StatusUnauthorized, resp.Body.String())
			}
		})
	}
}

func TestAPIKeyProtectedRoutesRequireAPIKeyHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	PublicRoutes(engine)

	protectedRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/models/call"},
		{http.MethodPost, "/api/v1/models/stream"},
		{http.MethodGet, "/api/v1/models"},
		{http.MethodPost, "/api/v1/models/tokens/estimate"},
		{http.MethodGet, "/api/v1/models/catalog"},
	}

	for _, rt := range protectedRoutes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d; body=%s", resp.Code, http.StatusUnauthorized, resp.Body.String())
			}
		})
	}
}

func TestInternalRoutesAreNotExposed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	if err := Initialize(engine); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	internalRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/internal/api/v1/providers"},
		{http.MethodPost, "/internal/api/v1/providers/register_api_key"},
	}

	for _, rt := range internalRoutes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			req := httptest.NewRequest(rt.method, rt.path, nil)
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want %d; body=%s", resp.Code, http.StatusNotFound, resp.Body.String())
			}
		})
	}
}
