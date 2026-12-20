package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/basktre/api-gateway/internal/middlewares"
	"github.com/gin-gonic/gin"
)

func TestAttachGatewayAuthentication(t *testing.T) {
	t.Setenv(gatewaySecretEnv, "shared-secret")
	request, err := http.NewRequest(http.MethodGet, "http://router.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(gatewaySecretHeader, "client-controlled-value")

	if err := attachGatewayAuthentication(request); err != nil {
		t.Fatalf("attachGatewayAuthentication returned error: %v", err)
	}
	if got := request.Header.Get(gatewaySecretHeader); got != "shared-secret" {
		t.Fatalf("gateway secret = %q, want shared-secret", got)
	}
}

func TestGoogleLoginHandlerForwardsOnlyVerifiedIdentity(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(gatewaySecretHeader); got != "shared-secret" {
			t.Errorf("gateway secret = %q, want shared-secret", got)
		}
		if got := r.Header.Get("X-User-Email"); got != "verified@example.com" {
			t.Errorf("forwarded email = %q, want verified@example.com", got)
		}
		if got := r.Header.Get("X-User-Sub"); got != "verified-google-subject" {
			t.Errorf("forwarded subject = %q, want verified-google-subject", got)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("authorization header leaked downstream: %q", got)
		}
		w.Header().Set("Access-Control-Allow-Origin", "https://downstream.invalid")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	forwarder := NewForwarder()
	engine.POST("/api/v1/auth/google-login", func(c *gin.Context) {
		c.Set("forward_user_email", "verified@example.com")
		c.Set("forward_user_sub", "verified-google-subject")
		c.Set("forward_user_name", "Verified User")
		c.Next()
	}, forwarder.GatewayAuthHandler())

	request := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google-login", nil)
	request.Header.Set("Authorization", "Bearer google-id-token")
	request.Header.Set(gatewaySecretHeader, "client-spoofed-secret")
	request.Header.Set("X-User-Email", "attacker@example.com")
	request.Header.Set("X-User-Sub", "attacker-subject")
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusNoContent, response.Body.String())
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("downstream CORS header leaked through gateway: %q", got)
	}
}

func TestAttachGatewayAuthenticationRequiresConfiguration(t *testing.T) {
	t.Setenv(gatewaySecretEnv, "")
	request, err := http.NewRequest(http.MethodGet, "http://router.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := attachGatewayAuthentication(request); err == nil {
		t.Fatal("expected missing gateway secret error")
	}
}

func TestSelectConfiguredValue(t *testing.T) {
	if got := middlewares.SelectConfiguredValue("environment-secret", "yaml-secret"); got != "environment-secret" {
		t.Fatalf("environment secret did not take precedence: %q", got)
	}
	if got := middlewares.SelectConfiguredValue("", " yaml-secret "); got != "yaml-secret" {
		t.Fatalf("YAML secret was not selected: %q", got)
	}
}

func TestGatewayAuthHandlerAndHeaderStripping(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/dashboard/workspace/42/usage":
			if got := r.Header.Get(gatewaySecretHeader); got != "shared-secret" {
				t.Errorf("gateway secret = %q, want shared-secret", got)
			}
			if got := r.Header.Get("X-User-Sub"); got != "verified-sub" {
				t.Errorf("forwarded sub = %q, want verified-sub", got)
			}
			if got := r.Header.Get("X-User-Email"); got != "verified@example.com" {
				t.Errorf("forwarded email = %q, want verified@example.com", got)
			}
			if got := r.Header.Get("X-User-Name"); got != "" {
				t.Errorf("spoofed name leaked downstream: %q", got)
			}
		case "/api/v1/providers":
			if got := r.Header.Get(gatewaySecretHeader); got != "" {
				t.Errorf("spoofed gateway secret leaked on unauthenticated route: %q", got)
			}
			if got := r.Header.Get("X-User-Sub"); got != "" {
				t.Errorf("spoofed user sub leaked on unauthenticated route: %q", got)
			}
			if got := r.Header.Get("X-User-Email"); got != "" {
				t.Errorf("spoofed user email leaked on unauthenticated route: %q", got)
			}
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	forwarder := NewForwarder()
	engine.GET("/api/v1/dashboard/workspace/:id/usage", func(c *gin.Context) {
		c.Set("forward_user_email", "verified@example.com")
		c.Set("forward_user_sub", "verified-sub")
		c.Next()
	}, forwarder.GatewayAuthHandler())
	engine.GET("/api/v1/providers", forwarder.Handler())

	authReq := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/workspace/42/usage", nil)
	authReq.Header.Set("Authorization", "Bearer google-id-token")
	authReq.Header.Set(gatewaySecretHeader, "spoofed-secret")
	authReq.Header.Set("X-User-Sub", "spoofed-sub")
	authReq.Header.Set("X-User-Email", "spoofed@example.com")
	authReq.Header.Set("X-User-Name", "Spoofed Name")
	authResp := httptest.NewRecorder()
	engine.ServeHTTP(authResp, authReq)
	if authResp.Code != http.StatusNoContent {
		t.Fatalf("authenticated route status = %d, want %d", authResp.Code, http.StatusNoContent)
	}

	publicReq := httptest.NewRequest(http.MethodGet, "/api/v1/providers", nil)
	publicReq.Header.Set(gatewaySecretHeader, "spoofed-secret")
	publicReq.Header.Set("X-User-Sub", "spoofed-sub")
	publicReq.Header.Set("X-User-Email", "spoofed@example.com")
	publicResp := httptest.NewRecorder()
	engine.ServeHTTP(publicResp, publicReq)
	if publicResp.Code != http.StatusNoContent {
		t.Fatalf("public route status = %d, want %d", publicResp.Code, http.StatusNoContent)
	}
}

func TestProxyFlushesSSEChunksForHandlerAndCompatibilityHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tc := range []struct {
		name  string
		path  string
		setup func(*gin.Engine, *Forwarder)
	}{
		{
			name: "Handler",
			path: "/api/v1/models/stream",
			setup: func(engine *gin.Engine, fwd *Forwarder) {
				engine.POST("/api/v1/models/stream", fwd.Handler())
			},
		},
		{
			name: "CompatibilityHandler",
			path: "/v1/chat/completions",
			setup: func(engine *gin.Engine, fwd *Forwarder) {
				engine.POST("/v1/chat/completions", fwd.CompatibilityHandler())
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunk1Ack := make(chan struct{})
			downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				flusher, ok := w.(http.Flusher)
				if !ok {
					t.Fatal("downstream ResponseWriter does not implement http.Flusher")
				}
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("data: first\n\n"))
				flusher.Flush()

				select {
				case <-chunk1Ack:
				case <-time.After(3 * time.Second):
					t.Error("timed out waiting for client to receive first SSE chunk before second chunk")
					return
				}

				_, _ = w.Write([]byte("data: second\n\n"))
				flusher.Flush()
			}))
			defer downstream.Close()
			t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

			engine := gin.New()
			tc.setup(engine, NewForwarder())
			gateway := httptest.NewServer(engine)
			defer gateway.Close()

			resp, err := http.Post(gateway.URL+tc.path, "application/json", strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("POST %s failed: %v", tc.path, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			if got := resp.Header.Get("Content-Type"); !strings.Contains(got, "text/event-stream") {
				t.Fatalf("Content-Type = %q, want text/event-stream", got)
			}

			reader := bufio.NewReader(resp.Body)
			line1, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("failed reading first SSE line: %v", err)
			}
			if line1 != "data: first\n" {
				t.Fatalf("first line = %q, want %q", line1, "data: first\n")
			}
			if _, err := reader.ReadString('\n'); err != nil {
				t.Fatalf("failed reading blank separator after first event: %v", err)
			}
			close(chunk1Ack)

			line2, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("failed reading second SSE line: %v", err)
			}
			if line2 != "data: second\n" {
				t.Fatalf("second line = %q, want %q", line2, "data: second\n")
			}
		})
	}
}

func TestNewForwarderRaisesIdleConnections(t *testing.T) {
	fwd := NewForwarder()
	tr, ok := fwd.client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected *http.Transport on forwarder client, got %T", fwd.client.Transport)
	}
	if tr.MaxIdleConnsPerHost <= http.DefaultMaxIdleConnsPerHost {
		t.Fatalf("MaxIdleConnsPerHost = %d, want > default (%d)", tr.MaxIdleConnsPerHost, http.DefaultMaxIdleConnsPerHost)
	}
	if tr.MaxIdleConns < tr.MaxIdleConnsPerHost {
		t.Fatalf("MaxIdleConns = %d < MaxIdleConnsPerHost = %d", tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout <= 0 {
		t.Fatalf("IdleConnTimeout = %v, want > 0", tr.IdleConnTimeout)
	}
}

func TestXUserIdStrippedOnAllHandlers(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	var gotHeader string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-User-Id")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	fwd := NewForwarder()
	for _, tc := range []struct {
		name    string
		handler gin.HandlerFunc
		want    string
	}{
		{"Handler", fwd.Handler(), ""},
		{"CompatibilityHandler", fwd.CompatibilityHandler(), ""},
		{"GatewaySecretOnlyHandler", fwd.GatewaySecretOnlyHandler(), ""},
		{"GatewayAuthHandler without context", fwd.GatewayAuthHandler(), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotHeader = "sentinel"
			engine := gin.New()
			engine.GET("/test", tc.handler)
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Header.Set("X-User-Id", "999")
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", resp.Code)
			}
			if gotHeader != tc.want {
				t.Fatalf("downstream X-User-Id = %q, want %q", gotHeader, tc.want)
			}
		})
	}
}

func TestGatewaySecretOnlyHandlerNeverForwardsIdentityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get(gatewaySecretHeader); got != "shared-secret" {
			t.Errorf("gateway secret = %q, want shared-secret", got)
		}
		for _, h := range []string{"Authorization", "X-User-Id", "X-User-Sub", "X-User-Email", "X-User-Name"} {
			if got := r.Header.Get(h); got != "" {
				t.Errorf("header %s leaked downstream: %q", h, got)
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	fwd := NewForwarder()
	engine.POST("/api/v1/auth/email/send-otp", func(c *gin.Context) {
		c.Set("forward_user_id", "123")
		c.Set("forward_user_email", "ctx@example.com")
		c.Set("forward_user_sub", "ctx-sub")
		c.Set("forward_user_name", "Ctx Name")
		c.Next()
	}, fwd.GatewaySecretOnlyHandler())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/send-otp", strings.NewReader(`{"email":"a@b.com"}`))
	req.Header.Set("Authorization", "Bearer spoof")
	req.Header.Set(gatewaySecretHeader, "spoof-secret")
	req.Header.Set("X-User-Id", "999")
	req.Header.Set("X-User-Sub", "spoof-sub")
	req.Header.Set("X-User-Email", "spoof@example.com")
	req.Header.Set("X-User-Name", "Spoof")
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
	}
}

func TestEmailOTPVerifyHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	t.Run("fails closed with 503 before calling upstream when unconfigured", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return false },
			func(int64, string, string) (string, time.Time, error) { return "", time.Time{}, errors.New("should not run") },
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"a@b.com","otp":"123456"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)

		if resp.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503; body=%s", resp.Code, resp.Body.String())
		}
		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})

	t.Run("mints token, preserves exact int64 id and additive fields, updates Content-Length", func(t *testing.T) {
		const exactID int64 = 9007199254740993
		exp := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)

		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get(gatewaySecretHeader); got != "shared-secret" {
				t.Errorf("gateway secret = %q, want shared-secret", got)
			}
			for _, h := range []string{"Authorization", "X-User-Id", "X-User-Sub", "X-User-Email", "X-User-Name"} {
				if got := r.Header.Get(h); got != "" {
					t.Errorf("header %s leaked downstream: %q", h, got)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Access-Control-Allow-Origin", "https://downstream.invalid")
			w.Header().Set("X-Custom", "preserved")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":9007199254740993,"email":"otp@example.com","name":null,"status":"active"},"is_new_user":true},"request_id":"req-abc"}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		var gotUserID int64
		var gotEmail, gotName string
		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return true },
			func(userID int64, email, name string) (string, time.Time, error) {
				gotUserID, gotEmail, gotName = userID, email, name
				return "signed.jwt.token", exp, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
		req.Header.Set("X-User-Id", "999")
		req.Header.Set("Authorization", "Bearer spoof")
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)

		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
		}
		if gotUserID != exactID || gotEmail != "otp@example.com" || gotName != "" {
			t.Fatalf("mint args = (%d, %q, %q), want (%d, %q, %q)", gotUserID, gotEmail, gotName, exactID, "otp@example.com", "")
		}
		if got := resp.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("CORS header leaked: %q", got)
		}
		if got := resp.Header().Get("X-Custom"); got != "preserved" {
			t.Fatalf("X-Custom = %q, want preserved", got)
		}
		if cl := resp.Header().Get("Content-Length"); cl != strconv.Itoa(resp.Body.Len()) {
			t.Fatalf("Content-Length = %q, want %d", cl, resp.Body.Len())
		}

		dec := json.NewDecoder(strings.NewReader(resp.Body.String()))
		dec.UseNumber()
		var body map[string]any
		if err := dec.Decode(&body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		data := body["data"].(map[string]any)
		if data["token"] != "signed.jwt.token" || data["token_type"] != "Bearer" || data["expires_at"] != exp.Format(time.RFC3339) {
			t.Fatalf("unexpected token fields: %+v", data)
		}
		if data["is_new_user"] != true || body["request_id"] != "req-abc" {
			t.Fatalf("additive fields lost: %+v", body)
		}
		user := data["user"].(map[string]any)
		if idStr := user["id"].(json.Number).String(); idStr != "9007199254740993" {
			t.Fatalf("user.id precision lost: %s", idStr)
		}
	})

	t.Run("passes through non-200 status and Retry-After unchanged", func(t *testing.T) {
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":"RATE_LIMIT_EXCEEDED","message":"slow down"}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) {
				t.Fatal("mint must not be called on non-200")
				return "", time.Time{}, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", resp.Code)
		}
		if resp.Header().Get("Retry-After") != "45" {
			t.Fatalf("Retry-After = %q, want 45", resp.Header().Get("Retry-After"))
		}
		if !strings.Contains(resp.Body.String(), "slow down") {
			t.Fatalf("unexpected body: %s", resp.Body.String())
		}
	})

	t.Run("fails closed with 503 before calling upstream when callbacks are nil", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		cases := []struct {
			name       string
			configured func() bool
			mint       func(int64, string, string) (string, time.Time, error)
		}{
			{"configured is nil", nil, func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil }},
			{"mint is nil", func() bool { return true }, nil},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				engine := gin.New()
				fwd := NewForwarder()
				engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(tc.configured, tc.mint))

				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"a@b.com","otp":"123456"}`))
				resp := httptest.NewRecorder()
				engine.ServeHTTP(resp, req)
				if resp.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503; body=%s", resp.Code, resp.Body.String())
				}
			})
		}
		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})

	t.Run("returns 500 when mint returns an error", func(t *testing.T) {
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":1,"email":"otp@example.com","status":"active"}}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) {
				return "", time.Time{}, errors.New("signing failure")
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500; body=%s", resp.Code, resp.Body.String())
		}
	})

	t.Run("strips stale ETag and reencoded headers and emits single X-Request-Id", func(t *testing.T) {
		exp := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"stale-etag"`)
			w.Header().Set("Content-MD5", "abc==")
			w.Header().Set("Digest", "sha-256=abc")
			w.Header().Set("X-Request-Id", "upstream-req-id")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":7,"email":"otp@example.com","status":"active"}}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		engine.Use(middlewares.RequestIDMiddleware())
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) { return "tok", exp, nil },
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
		}
		for _, h := range []string{"ETag", "Content-MD5", "Digest", "Transfer-Encoding"} {
			if got := resp.Header().Get(h); got != "" {
				t.Fatalf("header %s leaked: %q", h, got)
			}
		}
		reqIDs := resp.Header().Values("X-Request-Id")
		if len(reqIDs) != 1 || reqIDs[0] == "" || reqIDs[0] == "upstream-req-id" {
			t.Fatalf("X-Request-Id values = %v, want single gateway-generated ID", reqIDs)
		}
		if !isReencodedResponseHeader("Transfer-Encoding") {
			t.Fatal("expected Transfer-Encoding to be treated as a reencoded response header")
		}
	})

	t.Run("rejects oversized request body with 413 before calling upstream", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil },
		))
		engine.POST("/api/v1/auth/email/send-otp", fwd.GatewaySecretOnlyHandler())

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(strings.Repeat("x", defaultMaxAuthBodyBytes+1)))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body=%s", resp.Code, resp.Body.String())
		}

		chunkedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", io.NopCloser(strings.NewReader(strings.Repeat("x", defaultMaxAuthBodyBytes+1))))
		chunkedReq.ContentLength = -1
		chunkedResp := httptest.NewRecorder()
		engine.ServeHTTP(chunkedResp, chunkedReq)
		if chunkedResp.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("chunked status = %d, want 413; body=%s", chunkedResp.Code, chunkedResp.Body.String())
		}

		sendReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/send-otp", io.NopCloser(strings.NewReader(strings.Repeat("x", defaultMaxAuthBodyBytes+1))))
		sendReq.ContentLength = -1
		sendResp := httptest.NewRecorder()
		engine.ServeHTTP(sendResp, sendReq)
		if sendResp.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("send-otp chunked status = %d, want 413; body=%s", sendResp.Code, sendResp.Body.String())
		}

		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})

	t.Run("rejects inactive or malformed 200 responses with 502", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"inactive user", `{"success":true,"data":{"user":{"id":1,"email":"a@b.com","status":"suspended"}}}`},
			{"success false", `{"success":false,"data":{"user":{"id":1,"email":"a@b.com","status":"active"}}}`},
			{"float user id", `{"success":true,"data":{"user":{"id":1.5,"email":"a@b.com","status":"active"}}}`},
			{"non-positive id", `{"success":true,"data":{"user":{"id":0,"email":"a@b.com","status":"active"}}}`},
			{"missing email", `{"success":true,"data":{"user":{"id":1,"email":"","status":"active"}}}`},
			{"whitespace email", `{"success":true,"data":{"user":{"id":1,"email":"   ","status":"active"}}}`},
			{"non-string name", `{"success":true,"data":{"user":{"id":1,"email":"a@b.com","name":123,"status":"active"}}}`},
			{"invalid json", `{not-json`},
			{"oversized response", `{"success":true,"pad":"` + strings.Repeat("a", defaultMaxVerifyResponseBytes) + `"}`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, tc.body)
				}))
				defer downstream.Close()
				t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

				engine := gin.New()
				fwd := NewForwarder()
				engine.POST("/api/v1/auth/email/verify-otp", fwd.EmailOTPVerifyHandler(
					func() bool { return true },
					func(int64, string, string) (string, time.Time, error) {
						t.Fatal("mint must not be called for invalid response")
						return "", time.Time{}, nil
					},
				))

				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{}`))
				resp := httptest.NewRecorder()
				engine.ServeHTTP(resp, req)
				if resp.Code != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502; body=%s", resp.Code, resp.Body.String())
				}
			})
		}
	})
}

func TestGitHubExchangeHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv(gatewaySecretEnv, "shared-secret")

	t.Run("fails closed with 503 before calling upstream when disabled or unconfigured", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		cases := []struct {
			name         string
			enabled      func() bool
			configured   func() bool
			mint         func(int64, string, string) (string, time.Time, error)
			wantExpected bool
		}{
			{"disabled", func() bool { return false }, func() bool { return true }, func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil }, true},
			{"enabled nil fails closed", nil, func() bool { return true }, func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil }, true},
			{"jwt secret missing", func() bool { return true }, func() bool { return false }, func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil }, false},
			{"mint nil", func() bool { return true }, func() bool { return true }, nil, false},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var markedExpected bool
				engine := gin.New()
				engine.Use(func(c *gin.Context) {
					c.Next()
					markedExpected = c.GetBool("expected_service_unavailable")
				})
				fwd := NewForwarder()
				engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(tc.enabled, tc.configured, tc.mint))

				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
				resp := httptest.NewRecorder()
				engine.ServeHTTP(resp, req)
				if resp.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503; body=%s", resp.Code, resp.Body.String())
				}
				if markedExpected != tc.wantExpected {
					t.Fatalf("expected_service_unavailable = %v, want %v", markedExpected, tc.wantExpected)
				}
			})
		}
		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})

	t.Run("rewrites path to /api/v1/auth/github/login, strips identity headers, strips stale headers, mints JWT", func(t *testing.T) {
		exp := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		var gotPath string
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			if got := r.Header.Get(gatewaySecretHeader); got != "shared-secret" {
				t.Errorf("gateway secret = %q, want shared-secret", got)
			}
			for _, h := range []string{"Authorization", "X-User-Id", "X-User-Sub", "X-User-Email", "X-User-Name"} {
				if got := r.Header.Get(h); got != "" {
					t.Errorf("header %s leaked downstream: %q", h, got)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"stale"`)
			w.Header().Set("Content-MD5", "abc==")
			w.Header().Set("Digest", "sha-256=abc")
			w.Header().Set("X-Request-Id", "upstream-id")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":101,"email":"gh@example.com","name":"GH User","status":"active"},"is_new_user":true}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		var gotUserID int64
		var gotEmail, gotName string
		engine := gin.New()
		engine.Use(middlewares.RequestIDMiddleware())
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
			func() bool { return true },
			func() bool { return true },
			func(userID int64, email, name string) (string, time.Time, error) {
				gotUserID, gotEmail, gotName = userID, email, name
				return "gh.jwt.token", exp, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"oauth-code"}`))
		req.Header.Set("Authorization", "Bearer spoof")
		req.Header.Set(gatewaySecretHeader, "spoof-secret")
		req.Header.Set("X-User-Id", "999")
		req.Header.Set("X-User-Sub", "spoof-sub")
		req.Header.Set("X-User-Email", "spoof@example.com")
		req.Header.Set("X-User-Name", "Spoof")
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)

		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
		}
		if gotPath != "/api/v1/auth/github/login" {
			t.Fatalf("downstream path = %q, want /api/v1/auth/github/login", gotPath)
		}
		if gotUserID != 101 || gotEmail != "gh@example.com" || gotName != "GH User" {
			t.Fatalf("mint args = (%d, %q, %q), want (101, gh@example.com, GH User)", gotUserID, gotEmail, gotName)
		}
		for _, h := range []string{"ETag", "Content-MD5", "Digest", "Transfer-Encoding", "X-Content-Type-Options"} {
			if got := resp.Header().Get(h); got != "" {
				t.Fatalf("header %s leaked: %q", h, got)
			}
		}
		reqIDs := resp.Header().Values("X-Request-Id")
		if len(reqIDs) != 1 || reqIDs[0] == "" || reqIDs[0] == "upstream-id" {
			t.Fatalf("X-Request-Id values = %v, want single gateway-generated ID", reqIDs)
		}
		if !strings.Contains(resp.Body.String(), `"token":"gh.jwt.token"`) || !strings.Contains(resp.Body.String(), `"token_type":"Bearer"`) {
			t.Fatalf("missing minted token fields: %s", resp.Body.String())
		}
	})

	t.Run("passes non-200 status, body, and Retry-After through unchanged", func(t *testing.T) {
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/auth/github/login" {
				t.Errorf("downstream path = %q, want /api/v1/auth/github/login", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"success":false,"error":{"code":"UNAUTHORIZED","message":"bad code"}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
			func() bool { return true },
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) {
				t.Fatal("mint must not be called on non-200")
				return "", time.Time{}, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"bad"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401; body=%s", resp.Code, resp.Body.String())
		}
		if resp.Header().Get("Retry-After") != "30" {
			t.Fatalf("Retry-After = %q, want 30", resp.Header().Get("Retry-After"))
		}
		if !strings.Contains(resp.Body.String(), "bad code") {
			t.Fatalf("unexpected body: %s", resp.Body.String())
		}
	})

	t.Run("rejects oversized request body with 413 before calling upstream", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
			func() bool { return true },
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil },
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(strings.Repeat("x", defaultMaxAuthBodyBytes+1)))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body=%s", resp.Code, resp.Body.String())
		}

		chunkedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", io.NopCloser(strings.NewReader(strings.Repeat("x", defaultMaxAuthBodyBytes+1))))
		chunkedReq.ContentLength = -1
		chunkedResp := httptest.NewRecorder()
		engine.ServeHTTP(chunkedResp, chunkedReq)
		if chunkedResp.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("chunked status = %d, want 413; body=%s", chunkedResp.Code, chunkedResp.Body.String())
		}

		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})

	t.Run("rejects oversized or malformed 200 responses with 502", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{"oversized response", `{"success":true,"pad":"` + strings.Repeat("a", defaultMaxVerifyResponseBytes) + `"}`},
			{"missing user id", `{"success":true,"data":{"user":{"email":"gh@example.com","status":"active"}}}`},
			{"malformed json", `{not-json`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, tc.body)
				}))
				defer downstream.Close()
				t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

				engine := gin.New()
				fwd := NewForwarder()
				engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
					func() bool { return true },
					func() bool { return true },
					func(int64, string, string) (string, time.Time, error) {
						t.Fatal("mint must not be called for invalid response")
						return "", time.Time{}, nil
					},
				))

				req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
				resp := httptest.NewRecorder()
				engine.ServeHTTP(resp, req)
				if resp.Code != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502; body=%s", resp.Code, resp.Body.String())
				}
			})
		}
	})

	t.Run("returns 502 when upstream is unreachable", func(t *testing.T) {
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)
		downstream.Close()

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
			func() bool { return true },
			func() bool { return true },
			func(int64, string, string) (string, time.Time, error) {
				t.Fatal("mint must not be called when upstream is unreachable")
				return "", time.Time{}, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%s", resp.Code, resp.Body.String())
		}
	})

	t.Run("decompresses gzipped 200 response and strips Content-Encoding", func(t *testing.T) {
		exp := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		var gzBuf bytes.Buffer
		gz := gzip.NewWriter(&gzBuf)
		if _, err := gz.Write([]byte(`{"success":true,"data":{"user":{"id":202,"email":"gz@example.com","name":"GZ","status":"active"}}}`)); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}

		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Accept-Encoding"); got != "gzip" {
				t.Errorf("expected transport-negotiated Accept-Encoding: gzip, got %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.GitHubExchangeHandler(
			func() bool { return true },
			func() bool { return true },
			func(userID int64, email, name string) (string, time.Time, error) {
				if userID != 202 || email != "gz@example.com" || name != "GZ" {
					t.Errorf("unexpected mint args: (%d, %q, %q)", userID, email, name)
				}
				return "gz.jwt.token", exp, nil
			},
		))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
		req.Header.Set("Accept-Encoding", "br, gzip")
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
		}
		if got := resp.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("Content-Encoding leaked: %q", got)
		}
		if !strings.Contains(resp.Body.String(), `"token":"gz.jwt.token"`) {
			t.Fatalf("missing minted token: %s", resp.Body.String())
		}
	})

	t.Run("drops client query string on rewritten TargetPath and normalizes missing leading slash", func(t *testing.T) {
		exp := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		var gotPath, gotQuery string
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotQuery = r.URL.RawQuery
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":303,"email":"qs@example.com","status":"active"}}}`)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		engine := gin.New()
		fwd := NewForwarder()
		engine.POST("/api/v1/auth/github/exchange", fwd.SessionTokenExchangeHandler(SessionTokenExchangeOptions{
			Enabled:    func() bool { return true },
			Configured: func() bool { return true },
			Mint: func(int64, string, string) (string, time.Time, error) {
				return "qs.jwt.token", exp, nil
			},
			TargetPath: "api/v1/auth/github/login",
		}))

		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange?redirect=https://evil.example&foo=bar", strings.NewReader(`{"code":"abc"}`))
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body=%s", resp.Code, resp.Body.String())
		}
		if gotPath != "/api/v1/auth/github/login" {
			t.Fatalf("downstream path = %q, want /api/v1/auth/github/login", gotPath)
		}
		if gotQuery != "" {
			t.Fatalf("client query string leaked onto rewritten target path: %q", gotQuery)
		}
	})

	t.Run("rejects invalid TargetPath with 500 before calling upstream", func(t *testing.T) {
		calls := 0
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()
		t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

		for _, badPath := range []string{"/api/v1/auth/github/login?a=1", "/api/v1/auth/github/login#frag", "/api/v1/auth/github login"} {
			engine := gin.New()
			fwd := NewForwarder()
			engine.POST("/test", fwd.SessionTokenExchangeHandler(SessionTokenExchangeOptions{
				Enabled:    func() bool { return true },
				Configured: func() bool { return true },
				Mint:       func(int64, string, string) (string, time.Time, error) { return "tok", time.Now(), nil },
				TargetPath: badPath,
			}))

			req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{}`))
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)
			if resp.Code != http.StatusInternalServerError {
				t.Fatalf("bad TargetPath %q: status = %d, want 500; body=%s", badPath, resp.Code, resp.Body.String())
			}
		}
		if calls != 0 {
			t.Fatalf("upstream called %d times, want 0", calls)
		}
	})
}
