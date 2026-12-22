package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestModelTagRoutesForwardSlashedTagsOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var got string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	if err := Initialize(engine); err != nil {
		t.Fatal(err)
	}

	const tag = "/v1/models/novita/qwen/qwen4-max"
	cases := []struct {
		method, path string
		status       int
		upstream     string // "" means the router must not be called
		location     string
	}{
		{http.MethodGet, tag, http.StatusOK, tag, ""},
		{http.MethodGet, "/v1/models/novita%2Fqwen%2Fqwen4-max", http.StatusOK, tag, ""},
		{http.MethodGet, "/v1/models/gpt-5", http.StatusOK, "/v1/models/gpt-5", ""},
		{http.MethodGet, "/v1/models/gpt-5/?a=1", http.StatusMovedPermanently, "", "/v1/models/gpt-5?a=1"},
		{http.MethodGet, "/v1/models/", http.StatusMovedPermanently, "", "/v1/models"},
		{http.MethodGet, "/v1/models/../../internal/api/v1/providers", http.StatusNotFound, "", ""},
		{http.MethodGet, "/v1/models/a/%2e%2e/b", http.StatusNotFound, "", ""},
		{http.MethodPut, "/api/v1/workspace/1/fallbacks", http.StatusMethodNotAllowed, "", ""},
		{http.MethodDelete, "/api/v1/workspace/1/fallbacks/", http.StatusMethodNotAllowed, "", ""},
		{http.MethodPut, "/api/v1/workspace/1/fallbacks/novita/qwen/qwen4-max", http.StatusUnauthorized, "", ""},
		{http.MethodDelete, "/api/v1/workspace/1/fallbacks/novita%2Fqwen%2Fqwen4-max", http.StatusUnauthorized, "", ""},
		{http.MethodDelete, "/api/v1/workspace/1/fallbacks/gpt-5/", http.StatusTemporaryRedirect, "", "/api/v1/workspace/1/fallbacks/gpt-5"},
		{http.MethodPut, "/api/v1/workspace/1/fallbacks/../../../internal/api/v1/gateway-restart", http.StatusNotFound, "", ""},
	}
	for _, c := range cases {
		got = ""
		req := httptest.NewRequest(c.method, c.path, nil)
		req.Header.Set("Authorization", "Bearer test")
		if c.status == http.StatusUnauthorized {
			req.Header.Del("Authorization")
		}
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != c.status || got != c.upstream || w.Header().Get("Location") != c.location {
			t.Errorf("%s %s = %d upstream=%q location=%q, want %d %q %q", c.method, c.path, w.Code, got, w.Header().Get("Location"), c.status, c.upstream, c.location)
		}
	}
}
