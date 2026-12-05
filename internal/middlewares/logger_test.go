package middlewares

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRequestLoggerMiddlewareSkipsBufferingOnStreamingPaths(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, path := range []string{
		"/api/v1/models/stream",
		"/v1/chat/completions",
		"/v1/messages",
	} {
		t.Run(path, func(t *testing.T) {
			engine := gin.New()
			engine.Use(RequestLoggerMiddleware())

			var wrapped bool
			var implementsFlusher bool
			engine.POST(path, func(c *gin.Context) {
				_, wrapped = c.Writer.(*responseWriter)
				_, implementsFlusher = c.Writer.(http.Flusher)
				c.Header("Content-Type", "text/event-stream")
				c.Status(http.StatusOK)
				_, _ = c.Writer.Write([]byte("data: hello\n\n"))
			})

			req := httptest.NewRequest(http.MethodPost, path, nil)
			resp := httptest.NewRecorder()
			engine.ServeHTTP(resp, req)

			if wrapped {
				t.Fatalf("expected streaming path %s not to wrap c.Writer in responseWriter", path)
			}
			if !implementsFlusher {
				t.Fatalf("expected c.Writer on %s to implement http.Flusher", path)
			}
			if got := resp.Body.String(); got != "data: hello\n\n" {
				t.Fatalf("response body = %q, want %q", got, "data: hello\n\n")
			}
		})
	}
}

func TestRequestLoggerMiddlewareSkipsBufferingForEventStreamContentType(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(RequestLoggerMiddleware())

	var capturedWriter *responseWriter
	engine.GET("/api/v1/events", func(c *gin.Context) {
		var ok bool
		capturedWriter, ok = c.Writer.(*responseWriter)
		if !ok {
			t.Fatal("expected non-streaming path to use responseWriter")
		}
		c.Header("Content-Type", "text/event-stream; charset=utf-8")
		c.Status(http.StatusOK)
		_, _ = c.Writer.Write([]byte("data: chunk1\n\n"))
		_, _ = c.Writer.Write([]byte("data: chunk2\n\n"))
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	if capturedWriter == nil {
		t.Fatal("expected capturedWriter to be non-nil")
	}
	if !capturedWriter.skipBody {
		t.Fatal("expected skipBody to be true for text/event-stream response")
	}
	if capturedWriter.body.Len() != 0 {
		t.Fatalf("expected buffered response body to be empty, got %q", capturedWriter.body.String())
	}
	if got := resp.Body.String(); got != "data: chunk1\n\ndata: chunk2\n\n" {
		t.Fatalf("response body = %q, want %q", got, "data: chunk1\n\ndata: chunk2\n\n")
	}
}

func TestRequestLoggerMiddlewareBuffersNormalJSONResponses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(RequestLoggerMiddleware())

	var capturedWriter *responseWriter
	engine.GET("/api/v1/providers", func(c *gin.Context) {
		capturedWriter, _ = c.Writer.(*responseWriter)
		c.Data(http.StatusOK, "application/json", []byte(`{"ok":true}`))
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/providers", nil)
	resp := httptest.NewRecorder()
	engine.ServeHTTP(resp, req)

	if capturedWriter == nil {
		t.Fatal("expected capturedWriter to be non-nil")
	}
	if capturedWriter.skipBody {
		t.Fatal("expected skipBody to be false for application/json response")
	}
	if got := capturedWriter.body.String(); got != `{"ok":true}` {
		t.Fatalf("buffered body = %q, want %q", got, `{"ok":true}`)
	}
}
