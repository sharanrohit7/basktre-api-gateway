package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/basktre/api-gateway/internal/middlewares"
	"github.com/basktre/api-gateway/internal/proxy"
	"github.com/basktre/api-gateway/pkg/notifications/slack"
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
		{http.MethodGet, "/api/v1/billing/1/fx-rate"},
		{http.MethodGet, "/api/v1/billing/1/topups/quote?amount_inr=1000"},
		{http.MethodPost, "/api/v1/billing/1/topups"},
		{http.MethodGet, "/api/v1/billing/1/topups/order_123"},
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
		{http.MethodPost, "/internal/api/v1/gateway-restart"},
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

func TestCashfreeWebhookForwardsRawBodyAndHeadersWithoutGoogleAuth(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("GATEWAY_INTERNAL_SECRET", "shared-secret")

	// Odd spacing, "170.00" and a trailing newline make any JSON re-encoding visible.
	const body = `{"data": {"order": {"order_id": "bt_ord_1", "order_amount": 170.00}},  "type":"PAYMENT_SUCCESS_WEBHOOK"}` + "\n"
	webhookHeaders := map[string]string{
		"x-webhook-signature": "c2lnbmF0dXJlPT0=",
		"x-webhook-timestamp": "1765180800000",
		"x-webhook-version":   "2025-01-01",
		"x-idempotency-key":   "idem-abc-123",
	}

	var called bool
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/webhooks/cashfree" {
			t.Errorf("upstream got %s %s, want POST /api/v1/webhooks/cashfree", r.Method, r.URL.Path)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream body: %v", err)
		}
		if string(got) != body {
			t.Errorf("upstream body = %q, want exactly %q", got, body)
		}
		for name, want := range webhookHeaders {
			if v := r.Header.Get(name); v != want {
				t.Errorf("upstream header %s = %q, want %q", name, v, want)
			}
		}
		for _, name := range []string{"X-Basktre-Gateway-Secret", "X-User-Sub", "X-User-Email"} {
			if v := r.Header.Get(name); v != "" {
				t.Errorf("identity header %s must not reach the webhook upstream, got %q", name, v)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid signature"}`))
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	// Full Initialize so every global middleware (CORS, method restriction,
	// rate limit, request logger, error reporter) is in the path.
	engine := gin.New()
	if err := Initialize(engine); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/cashfree", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for name, value := range webhookHeaders {
		req.Header.Set(name, value)
	}
	// Spoofed identity must be stripped on this unauthenticated route.
	req.Header.Set("X-Basktre-Gateway-Secret", "spoofed")
	req.Header.Set("X-User-Sub", "spoofed-sub")
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	if !called {
		t.Fatalf("upstream was not called; status=%d body=%s", resp.Code, resp.Body.String())
	}
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want upstream status %d", resp.Code, http.StatusUnauthorized)
	}
	if got := resp.Body.String(); got != `{"error":"invalid signature"}` {
		t.Fatalf("body = %q, want upstream body unchanged", got)
	}
}

func TestBillingQuoteForwardsQueryString(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("GATEWAY_INTERNAL_SECRET", "shared-secret")

	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/billing/7/topups/quote" || r.URL.RawQuery != "amount_inr=1000" {
			t.Errorf("upstream got %s?%s, want /api/v1/billing/7/topups/quote?amount_inr=1000", r.URL.Path, r.URL.RawQuery)
		}
		if got := r.Header.Get("X-User-Sub"); got != "verified-sub" {
			t.Errorf("X-User-Sub = %q, want verified-sub", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	// Stand in for GoogleAuthMiddleware (which needs a real Google token) with
	// the same context keys, then use the same forwarder the route uses.
	engine := gin.New()
	fwd := proxy.NewForwarder()
	engine.GET("/api/v1/billing/:workspace_id/topups/quote", func(c *gin.Context) {
		c.Set("forward_user_sub", "verified-sub")
		c.Next()
	}, fwd.GatewayAuthHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/billing/7/topups/quote?amount_inr=1000", nil)
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", resp.Code, http.StatusOK, resp.Body.String())
	}
}

// With the allowlist on, only Cashfree's IPs (as nginx reports them) reach
// the router; anyone else gets 403 at the gateway.
func TestCashfreeWebhookIPAllowlist(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("SERVER_SECURITY_WEBHOOKS_CASHFREE_IP_ALLOWLIST_ENABLED", "true")
	t.Setenv("CASHFREE_WEBHOOK_ALLOWED_IPS", "52.66.101.190,3.109.102.144")

	calls := 0
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	PublicRoutes(engine)

	send := func(remoteAddr, realIP string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/cashfree", strings.NewReader(`{}`))
		req.RemoteAddr = remoteAddr
		if realIP != "" {
			req.Header.Set("X-Real-IP", realIP)
		}
		resp := httptest.NewRecorder()
		engine.ServeHTTP(resp, req)
		return resp.Code
	}
	if code := send("127.0.0.1:40000", "3.109.102.144"); code != http.StatusOK || calls != 1 {
		t.Fatalf("Cashfree IP via nginx: status %d, calls %d", code, calls)
	}
	if code := send("127.0.0.1:40000", "203.0.113.9"); code != http.StatusForbidden || calls != 1 {
		t.Fatalf("other IP via nginx: status %d, calls %d", code, calls)
	}
	if code := send("203.0.113.9:40000", "52.66.101.190"); code != http.StatusForbidden || calls != 1 {
		t.Fatalf("spoofed X-Real-IP from a direct caller: status %d, calls %d", code, calls)
	}
}

func TestEmailOTPRoutesAndSessionAuthWiring(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "0123456789abcdef0123456789abcdef"
	t.Setenv("SESSION_JWT_SECRET", secret)
	t.Setenv("GATEWAY_INTERNAL_SECRET", "shared-secret")
	t.Setenv("GOOGLE_CLIENT_ID", "")

	var gotPath, gotSecret, gotUserID, gotUserSub, gotUserEmail string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotSecret = r.Header.Get("X-Basktre-Gateway-Secret")
		gotUserID = r.Header.Get("X-User-Id")
		gotUserSub = r.Header.Get("X-User-Sub")
		gotUserEmail = r.Header.Get("X-User-Email")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.URL.Path == "/api/v1/auth/email/verify-otp" {
			_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":42,"email":"otp@example.com","name":"OTP","status":"active"}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"success":true}`)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	PublicRoutes(engine)

	// send-otp strips spoofed X-User-Id and forwards gateway secret only.
	sendReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/send-otp", strings.NewReader(`{"email":"otp@example.com"}`))
	sendReq.RemoteAddr = "127.0.0.1:40000"
	sendReq.Header.Set("X-Real-IP", "198.51.100.1")
	sendReq.Header.Set("X-User-Id", "999")
	sendReq.Header.Set("X-User-Sub", "spoof-sub")
	sendResp := httptest.NewRecorder()
	engine.ServeHTTP(sendResp, sendReq)
	if sendResp.Code != http.StatusOK {
		t.Fatalf("send-otp status = %d, want 200; body=%s", sendResp.Code, sendResp.Body.String())
	}
	if gotPath != "/api/v1/auth/email/send-otp" || gotSecret != "shared-secret" || gotUserID != "" || gotUserSub != "" {
		t.Fatalf("send-otp upstream got path=%q secret=%q uid=%q sub=%q", gotPath, gotSecret, gotUserID, gotUserSub)
	}

	// send-otp enforces per-IP burst limit (default burst 5).
	for i := 0; i < 4; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/send-otp", strings.NewReader(`{"email":"otp@example.com"}`))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.1")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("send-otp request %d status = %d, want 200", i+2, w.Code)
		}
	}
	limitedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/send-otp", strings.NewReader(`{"email":"otp@example.com"}`))
	limitedReq.RemoteAddr = "127.0.0.1:40000"
	limitedReq.Header.Set("X-Real-IP", "198.51.100.1")
	limitedResp := httptest.NewRecorder()
	engine.ServeHTTP(limitedResp, limitedReq)
	if limitedResp.Code != http.StatusTooManyRequests {
		t.Fatalf("send-otp 6th request status = %d, want 429; body=%s", limitedResp.Code, limitedResp.Body.String())
	}
	if limitedResp.Header().Get("Retry-After") == "" {
		t.Fatal("send-otp 429 missing Retry-After header")
	}

	// verify-otp mints session JWT.
	verifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
	verifyReq.RemoteAddr = "127.0.0.1:40000"
	verifyReq.Header.Set("X-Real-IP", "198.51.100.2")
	verifyReq.Header.Set("X-User-Id", "999")
	verifyResp := httptest.NewRecorder()
	engine.ServeHTTP(verifyResp, verifyReq)
	if verifyResp.Code != http.StatusOK {
		t.Fatalf("verify-otp status = %d, want 200; body=%s", verifyResp.Code, verifyResp.Body.String())
	}
	if !strings.Contains(verifyResp.Body.String(), `"token_type":"Bearer"`) {
		t.Fatalf("verify-otp missing token_type: %s", verifyResp.Body.String())
	}
	if gotUserID != "" || gotSecret != "shared-secret" {
		t.Fatalf("verify-otp upstream got secret=%q uid=%q", gotSecret, gotUserID)
	}

	// verify-otp enforces per-IP burst limit (default burst 10).
	for i := 0; i < 10; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.3")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("verify-otp request %d status = %d, want 200", i+1, w.Code)
		}
	}
	verifyLimitedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/email/verify-otp", strings.NewReader(`{"email":"otp@example.com","otp":"123456"}`))
	verifyLimitedReq.RemoteAddr = "127.0.0.1:40000"
	verifyLimitedReq.Header.Set("X-Real-IP", "198.51.100.3")
	verifyLimitedResp := httptest.NewRecorder()
	engine.ServeHTTP(verifyLimitedResp, verifyLimitedReq)
	if verifyLimitedResp.Code != http.StatusTooManyRequests {
		t.Fatalf("verify-otp 11th request status = %d, want 429; body=%s", verifyLimitedResp.Code, verifyLimitedResp.Body.String())
	}
	if verifyLimitedResp.Header().Get("Retry-After") == "" {
		t.Fatal("verify-otp 429 missing Retry-After header")
	}

	token, _, err := middlewares.MintSessionJWT(42, "otp@example.com", "OTP")
	if err != nil {
		t.Fatal(err)
	}

	// AuthMiddleware routes accept session JWT and forward X-User-Id (no X-User-Sub).
	wsReq := httptest.NewRequest(http.MethodGet, "/api/v1/workspace/user/42", nil)
	wsReq.Header.Set("Authorization", "Bearer "+token)
	wsReq.Header.Set("X-User-Id", "999")
	wsReq.Header.Set("X-User-Sub", "spoof-sub")
	wsResp := httptest.NewRecorder()
	engine.ServeHTTP(wsResp, wsReq)
	if wsResp.Code != http.StatusOK {
		t.Fatalf("workspace status = %d, want 200; body=%s", wsResp.Code, wsResp.Body.String())
	}
	if gotUserID != "42" || gotUserEmail != "otp@example.com" || gotUserSub != "" {
		t.Fatalf("workspace upstream got uid=%q email=%q sub=%q", gotUserID, gotUserEmail, gotUserSub)
	}

	// google-login stays on GoogleAuthMiddleware (not AuthMiddleware), so with
	// GOOGLE_CLIENT_ID unset it refuses to accept the valid email session JWT.
	googleReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/google-login", nil)
	googleReq.Header.Set("Authorization", "Bearer "+token)
	googleResp := httptest.NewRecorder()
	engine.ServeHTTP(googleResp, googleReq)
	if googleResp.Code != http.StatusInternalServerError {
		t.Fatalf("google-login status = %d, want 500 (GoogleAuthMiddleware without GOOGLE_CLIENT_ID); body=%s", googleResp.Code, googleResp.Body.String())
	}
}

func TestGitHubExchangeRouteDisabledAndRateLimited(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "0123456789abcdef0123456789abcdef"
	t.Setenv("SESSION_JWT_SECRET", secret)
	t.Setenv("GATEWAY_INTERNAL_SECRET", "shared-secret")

	calls := 0
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/v1/auth/github/login" {
			t.Errorf("upstream path = %q, want /api/v1/auth/github/login", r.URL.Path)
		}
		if got := r.Header.Get("X-Basktre-Gateway-Secret"); got != "shared-secret" {
			t.Errorf("gateway secret = %q, want shared-secret", got)
		}
		for _, h := range []string{"Authorization", "X-User-Id", "X-User-Sub", "X-User-Email", "X-User-Name"} {
			if got := r.Header.Get(h); got != "" {
				t.Errorf("header %s leaked downstream: %q", h, got)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"success":true,"data":{"user":{"id":55,"email":"gh@example.com","name":"GH","status":"active"}}}`)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	// Stub Slack to confirm default-disabled 503 does not alert through ErrorReporterMiddleware.
	slackReceived := make(chan string, 2)
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		slackReceived <- string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()
	prevSlack := slack.Get()
	slack.Set(slack.NewClient(slackSrv.URL))
	t.Cleanup(func() { slack.Set(prevSlack) })

	// Default (auth.github.enabled unset -> false): fails closed with 503 and marks expected_service_unavailable.
	t.Setenv("AUTH_GITHUB_ENABLED", "")
	var markedExpected bool
	disabledEngine := gin.New()
	disabledEngine.Use(func(c *gin.Context) {
		c.Next()
		markedExpected = c.GetBool("expected_service_unavailable")
	})
	if err := Initialize(disabledEngine); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("X-Real-IP", "198.51.100.10")
	resp := httptest.NewRecorder()
	disabledEngine.ServeHTTP(resp, req)
	if resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled github exchange status = %d, want 503; body=%s", resp.Code, resp.Body.String())
	}
	if !markedExpected {
		t.Fatal("expected disabled github exchange 503 to set expected_service_unavailable")
	}
	if calls != 0 {
		t.Fatalf("upstream called %d times when disabled, want 0", calls)
	}
	select {
	case msg := <-slackReceived:
		t.Fatalf("unexpected Slack alert for disabled github exchange 503: %q", msg)
	case <-time.After(150 * time.Millisecond):
	}

	// Enabled: forwards to /api/v1/auth/github/login, strips identity headers, attaches gateway secret,
	// mints JWT, and enforces per-IP burst limit (default 5) with Retry-After on 429.
	t.Setenv("AUTH_GITHUB_ENABLED", "true")
	enabledEngine := gin.New()
	PublicRoutes(enabledEngine)

	for i := 0; i < 5; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("X-Real-IP", "198.51.100.11")
		r.Header.Set("Authorization", "Bearer spoof")
		r.Header.Set("X-Basktre-Gateway-Secret", "spoof-secret")
		r.Header.Set("X-User-Id", "999")
		r.Header.Set("X-User-Sub", "spoof-sub")
		r.Header.Set("X-User-Email", "spoof@example.com")
		r.Header.Set("X-User-Name", "Spoof")
		w := httptest.NewRecorder()
		enabledEngine.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("github exchange request %d status = %d, want 200; body=%s", i+1, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"token_type":"Bearer"`) {
			t.Fatalf("github exchange missing token_type: %s", w.Body.String())
		}
	}

	limitedReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
	limitedReq.RemoteAddr = "127.0.0.1:40000"
	limitedReq.Header.Set("X-Real-IP", "198.51.100.11")
	limitedResp := httptest.NewRecorder()
	enabledEngine.ServeHTTP(limitedResp, limitedReq)
	if limitedResp.Code != http.StatusTooManyRequests {
		t.Fatalf("github exchange 6th request status = %d, want 429; body=%s", limitedResp.Code, limitedResp.Body.String())
	}
	if limitedResp.Header().Get("Retry-After") == "" {
		t.Fatal("github exchange 429 missing Retry-After header")
	}

	// Enabled but missing SESSION_JWT_SECRET: genuine 503 must NOT set expected_service_unavailable and MUST alert.
	t.Setenv("SESSION_JWT_SECRET", "")
	markedExpected = false
	unconfReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/github/exchange", strings.NewReader(`{"code":"abc"}`))
	unconfReq.RemoteAddr = "127.0.0.1:40000"
	unconfReq.Header.Set("X-Real-IP", "198.51.100.12")
	unconfResp := httptest.NewRecorder()
	disabledEngine.ServeHTTP(unconfResp, unconfReq)
	if unconfResp.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured github exchange status = %d, want 503; body=%s", unconfResp.Code, unconfResp.Body.String())
	}
	if markedExpected {
		t.Fatal("expected unconfigured github exchange 503 NOT to set expected_service_unavailable")
	}
	select {
	case msg := <-slackReceived:
		if !strings.Contains(msg, "[503]") || !strings.Contains(msg, "/api/v1/auth/github/exchange") {
			t.Fatalf("unexpected Slack alert payload for unconfigured 503: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Slack alert on unconfigured github exchange 503")
	}
}
