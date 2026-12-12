package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/basktre/api-gateway/pkg/logger"
	"github.com/gin-gonic/gin"
)

// logFile receives the logs of the whole test process: the logger can be set
// up only once, so repeated runs (-count) share it.
var logFile *os.File

func TestMain(m *testing.M) {
	f, err := os.CreateTemp("", "gateway-log")
	if err != nil {
		panic(err)
	}
	stderr := os.Stderr
	os.Stderr = f // the logger opens os.Stderr once, here
	err = logger.Initialize("debug", "json")
	os.Stderr = stderr
	if err != nil {
		panic(err)
	}
	logFile = f
	code := m.Run()
	_ = f.Close()
	_ = os.Remove(f.Name())
	os.Exit(code)
}

// captureLogs also sends gin's own log to logFile, and returns a function that
// reads what was logged since this call.
func captureLogs(t *testing.T) func() string {
	t.Helper()
	ginWriter := gin.DefaultErrorWriter
	gin.DefaultErrorWriter = logFile
	t.Cleanup(func() { gin.DefaultErrorWriter = ginWriter })
	read := func() string {
		b, err := os.ReadFile(logFile.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := len(read())
	return func() string { return read()[before:] }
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
