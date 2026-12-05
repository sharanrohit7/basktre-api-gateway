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
		{http.MethodGet, "/api/v1/models/by-providers"},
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
		{http.MethodPost, "/api/v1/workspace/1/byok/credentials/openai"},
		{http.MethodPut, "/api/v1/workspace/1/byok/credentials/openai/order"},
		{http.MethodDelete, "/api/v1/workspace/1/byok/credentials/openai/7"},
		{http.MethodGet, "/api/v1/workspace/1/models"},
		{http.MethodGet, "/api/v1/workspace/1/navigation"},
		{http.MethodGet, "/api/v1/workspace/1/fallbacks"},
		{http.MethodPut, "/api/v1/workspace/1/fallbacks/gpt-5"},
		{http.MethodDelete, "/api/v1/workspace/1/fallbacks/gpt-5"},
		{http.MethodGet, "/api/v1/wallet/1"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/usage"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/usage/daily"},
		{http.MethodGet, "/api/v1/dashboard/workspace/1/usage/by-key"},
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
		{http.MethodGet, "/api/v1/models/list"},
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

func TestModelsListRequiresAPIKeyAndRejectsBearerOnlyAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/models/list" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("api-key"); got != "bt-test-key" {
			t.Errorf("api-key = %q, want bt-test-key", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	PublicRoutes(engine)

	bearerReq := httptest.NewRequest(http.MethodGet, "/api/v1/models/list", nil)
	bearerReq.Header.Set("Authorization", "Bearer some-google-token")
	bearerResp := httptest.NewRecorder()
	engine.ServeHTTP(bearerResp, bearerReq)
	if bearerResp.Code != http.StatusUnauthorized {
		t.Fatalf("bearer-only status = %d, want %d; body=%s", bearerResp.Code, http.StatusUnauthorized, bearerResp.Body.String())
	}

	apiKeyReq := httptest.NewRequest(http.MethodGet, "/api/v1/models/list", nil)
	apiKeyReq.Header.Set("api-key", "bt-test-key")
	apiKeyResp := httptest.NewRecorder()
	engine.ServeHTTP(apiKeyResp, apiKeyReq)
	if apiKeyResp.Code != http.StatusOK {
		t.Fatalf("api-key status = %d, want %d; body=%s", apiKeyResp.Code, http.StatusOK, apiKeyResp.Body.String())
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
