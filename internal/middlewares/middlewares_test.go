package middlewares

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/basktre/api-gateway/pkg/notifications/slack"
	"github.com/gin-gonic/gin"
)

func TestErrorReporterMiddlewareSendsAlertAfterRequestCancel(t *testing.T) {
	gin.SetMode(gin.TestMode)

	received := make(chan string, 1)
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	prev := slack.Get()
	slack.Set(slack.NewClient(slackSrv.URL))
	t.Cleanup(func() { slack.Set(prev) })

	engine := gin.New()
	engine.Use(RequestIDMiddleware())
	engine.Use(ErrorReporterMiddleware())
	engine.GET("/boom", func(c *gin.Context) {
		c.Status(http.StatusInternalServerError)
	})

	reqCtx, cancelReq := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/boom", nil).WithContext(reqCtx)
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	// Cancel immediately as http.Server does once a response finishes.
	cancelReq()

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}

	select {
	case msg := <-received:
		if !strings.Contains(msg, "5XX Error on api-gateway [500]") || !strings.Contains(msg, "/boom") {
			t.Fatalf("unexpected alert payload: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Slack 5xx alert after request context cancellation")
	}
}

func TestErrorReporterMiddlewareSkipsExpectedServiceUnavailable(t *testing.T) {
	gin.SetMode(gin.TestMode)

	received := make(chan string, 4)
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer slackSrv.Close()

	prev := slack.Get()
	slack.Set(slack.NewClient(slackSrv.URL))
	t.Cleanup(func() { slack.Set(prev) })

	engine := gin.New()
	engine.Use(RequestIDMiddleware())
	engine.Use(ErrorReporterMiddleware())
	engine.GET("/disabled", func(c *gin.Context) {
		MarkExpectedServiceUnavailable(c)
		c.Status(http.StatusServiceUnavailable)
	})
	engine.GET("/unconfigured", func(c *gin.Context) {
		c.Status(http.StatusServiceUnavailable)
	})
	engine.GET("/flagged-500", func(c *gin.Context) {
		MarkExpectedServiceUnavailable(c)
		c.Status(http.StatusInternalServerError)
	})

	// Intentional disabled 503 must not emit a Slack alert.
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/disabled", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled status = %d, want 503", rec.Code)
	}
	select {
	case msg := <-received:
		t.Fatalf("expected no Slack alert for disabled 503, got %q", msg)
	case <-time.After(150 * time.Millisecond):
	}

	// Genuine 503 without the flag must still alert.
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/unconfigured", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured status = %d, want 503", rec.Code)
	}
	select {
	case msg := <-received:
		if !strings.Contains(msg, "[503]") || !strings.Contains(msg, "/unconfigured") {
			t.Fatalf("unexpected alert payload: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Slack alert on unconfigured 503")
	}

	// Non-503 status must still alert even if the flag was set.
	rec = httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/flagged-500", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("flagged-500 status = %d, want 500", rec.Code)
	}
	select {
	case msg := <-received:
		if !strings.Contains(msg, "[500]") || !strings.Contains(msg, "/flagged-500") {
			t.Fatalf("unexpected alert payload: %q", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Slack alert on flagged 500")
	}
}
