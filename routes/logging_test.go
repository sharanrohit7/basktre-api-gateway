package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/basktre/api-gateway/pkg/logger"
	"github.com/gin-gonic/gin"
)

// captureLogs sends the real logger and gin's own log to a file and returns a
// function that reads it.
func captureLogs(t *testing.T) func() string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	stderr, ginWriter := os.Stderr, gin.DefaultErrorWriter
	os.Stderr, gin.DefaultErrorWriter = f, f
	t.Cleanup(func() {
		os.Stderr, gin.DefaultErrorWriter = stderr, ginWriter
		f.Close()
	})
	if err := logger.Initialize("debug", "json"); err != nil {
		t.Fatal(err)
	}
	return func() string {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

// onlyReader hides the length, so the client sends a chunked body.
type onlyReader struct{ io.Reader }

// Bodies, query strings and keys pass through the whole middleware chain
// unchanged and never reach the logs, not even when a handler panics.
func TestSecretsAreForwardedButNeverLogged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logs := captureLogs(t)

	const answer = `{"answer": "sekret-answer"}`
	var gotBody, gotQuery string
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotQuery = string(b), r.URL.RawQuery
		_, _ = io.WriteString(w, answer)
	}))
	defer downstream.Close()
	t.Setenv("DOWNSTREAM_BASE_URL", downstream.URL)

	engine := gin.New()
	if err := Initialize(engine); err != nil {
		t.Fatal(err)
	}
	engine.POST("/panic", func(*gin.Context) { panic("boom") })
	engine.POST("/abort", func(*gin.Context) { panic(http.ErrAbortHandler) })
	gateway := httptest.NewServer(engine)
	defer gateway.Close()

	send := func(path string, body io.Reader) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, gateway.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("api-key", "sekret-key")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	large := `{"prompt":  "sekret-prompt ` + strings.Repeat("x", 1<<20) + `"}` + "\n"
	for name, body := range map[string]struct {
		reader io.Reader
		want   string
	}{
		"sized":   {strings.NewReader(large), large},
		"chunked": {onlyReader{strings.NewReader(large)}, large},
		"empty":   {nil, ""},
	} {
		status, got := send("/api/v1/models/call?key=sekret-query", body.reader)
		if status != http.StatusOK || got != answer {
			t.Errorf("%s: response %d %q, want 200 %q", name, status, got, answer)
		}
		if gotBody != body.want || gotQuery != "key=sekret-query" {
			t.Errorf("%s: router got %d body bytes and query %q, want %d bytes unchanged", name, len(gotBody), gotQuery, len(body.want))
		}
	}
	if status, _ := send("/panic", nil); status != http.StatusInternalServerError {
		t.Errorf("panic status = %d, want 500", status)
	}
	send("/abort", nil)

	out := logs()
	if strings.Contains(out, "sekret") {
		t.Error("a body, query string or key reached the logs")
	}
	for _, want := range []string{"[API Incoming] POST /api/v1/models/call", "[API Completed] Status: 200 | Latency:", "panic recovered"} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %q", want)
		}
	}
}
