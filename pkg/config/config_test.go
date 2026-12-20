package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGetIntDefaultWithYAMLInts(t *testing.T) {
	prev := instance
	t.Cleanup(func() { instance = prev })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
server:
  max_body_bytes: 4194304
  security:
    rateLimit:
      qps: 100
      zero_val: 0
      negative_val: -7
      float_val: 12.9
      string_val: "not-an-int"
      overflow_val: 18446744073709551615
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	data, err := loadFile(cfgPath)
	if err != nil {
		t.Fatalf("loadFile failed: %v", err)
	}
	instance = &Config{data: data}

	tests := []struct {
		key  string
		def  int
		want int
	}{
		{"server.security.rateLimit.qps", 1, 100},
		{"server.max_body_bytes", 1, 4194304},
		{"server.security.rateLimit.zero_val", 42, 0},
		{"server.security.rateLimit.negative_val", 42, -7},
		{"server.security.rateLimit.float_val", 42, 12},
		{"server.security.rateLimit.string_val", 42, 42},
		{"server.security.rateLimit.overflow_val", 42, 42},
		{"server.security.rateLimit.missing", 55, 55},
	}

	for _, tc := range tests {
		if got := GetIntDefault(tc.key, tc.def); got != tc.want {
			t.Errorf("GetIntDefault(%q, %d) = %d, want %d", tc.key, tc.def, got, tc.want)
		}
	}

	if got := GetPositiveIntDefault("server.security.rateLimit.zero_val", 42); got != 42 {
		t.Errorf("GetPositiveIntDefault on 0 = %d, want 42", got)
	}
	if got := GetPositiveIntDefault("server.security.rateLimit.negative_val", 42); got != 42 {
		t.Errorf("GetPositiveIntDefault on -7 = %d, want 42", got)
	}
	if got := GetPositiveIntDefault("server.security.rateLimit.qps", 42); got != 100 {
		t.Errorf("GetPositiveIntDefault on 100 = %d, want 100", got)
	}

	instance = nil
	if got := GetIntDefault("server.security.rateLimit.qps", 77); got != 77 {
		t.Errorf("GetIntDefault with nil instance = %d, want 77", got)
	}
}

func TestGetBoolDefault(t *testing.T) {
	prev := instance
	t.Cleanup(func() { instance = prev })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
auth:
  google:
    enabled: true
  github:
    enabled: false
    non_bool: "yes"
    quoted_false: "false"
    null_val: null
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	data, err := loadFile(cfgPath)
	if err != nil {
		t.Fatalf("loadFile failed: %v", err)
	}
	instance = &Config{data: data}

	var logBuf bytes.Buffer
	prevLogOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevLogOut) })

	if got := GetBoolDefault("auth.google.enabled", false); !got {
		t.Errorf("GetBoolDefault(auth.google.enabled, false) = %v, want true", got)
	}
	if got := GetBoolDefault("auth.github.enabled", true); got {
		t.Errorf("GetBoolDefault(auth.github.enabled, true) = %v, want false", got)
	}

	logBuf.Reset()
	if got := GetBoolDefault("auth.github.non_bool", true); !got {
		t.Errorf("GetBoolDefault(auth.github.non_bool, true) = %v, want true", got)
	}
	if !strings.Contains(logBuf.String(), "auth.github.non_bool") || !strings.Contains(logBuf.String(), "falling back") {
		t.Errorf("expected warning log for non-bool YAML value, got %q", logBuf.String())
	}

	logBuf.Reset()
	if got := GetBoolDefault("auth.github.quoted_false", true); !got {
		t.Errorf("GetBoolDefault(auth.github.quoted_false, true) = %v, want true", got)
	}
	if !strings.Contains(logBuf.String(), "auth.github.quoted_false") || !strings.Contains(logBuf.String(), "falling back") {
		t.Errorf("expected warning log for quoted YAML bool, got %q", logBuf.String())
	}

	logBuf.Reset()
	if got := GetBoolDefault("auth.github.null_val", true); !got {
		t.Errorf("GetBoolDefault(auth.github.null_val, true) = %v, want true", got)
	}
	if got := GetBoolDefault("auth.github.null_val", false); got {
		t.Errorf("GetBoolDefault(auth.github.null_val, false) = %v, want false", got)
	}
	if logBuf.Len() != 0 {
		t.Errorf("expected no warning log for YAML null, got %q", logBuf.String())
	}

	if got := GetBoolDefault("auth.missing", true); !got {
		t.Errorf("GetBoolDefault(auth.missing, true) = %v, want true", got)
	}
	if got := GetBoolDefault("auth.missing", false); got {
		t.Errorf("GetBoolDefault(auth.missing, false) = %v, want false", got)
	}

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"1", true},
		{"0", false},
		{"TRUE", true},
		{"FALSE", false},
		{" true ", true},
		{"false", false},
		{"true", true},
	} {
		t.Setenv("AUTH_GOOGLE_ENABLED", tc.raw)
		if got := GetBoolDefault("auth.google.enabled", !tc.want); got != tc.want {
			t.Errorf("env %q: got %v, want %v", tc.raw, got, tc.want)
		}
	}

	t.Setenv("AUTH_GITHUB_ENABLED", "true")
	if got := GetBoolDefault("auth.github.enabled", false); !got {
		t.Errorf("env override true failed: got %v, want true", got)
	}

	logBuf.Reset()
	t.Setenv("AUTH_GITHUB_ENABLED", "not-a-bool")
	if got := GetBoolDefault("auth.github.enabled", true); got {
		t.Errorf("invalid env should fall back to YAML false: got %v, want false", got)
	}
	if !strings.Contains(logBuf.String(), "AUTH_GITHUB_ENABLED") || !strings.Contains(logBuf.String(), "falling back") {
		t.Errorf("expected warning log for invalid env bool, got %q", logBuf.String())
	}

	logBuf.Reset()
	t.Setenv("AUTH_GOOGLE_ENABLED", "not-a-bool")
	if got := GetBoolDefault("auth.google.enabled", false); !got {
		t.Errorf("invalid env over YAML true should fall back to true: got %v, want true", got)
	}
	if !strings.Contains(logBuf.String(), "AUTH_GOOGLE_ENABLED") || !strings.Contains(logBuf.String(), "falling back") {
		t.Errorf("expected warning log for invalid env bool over YAML true, got %q", logBuf.String())
	}

	instance = nil
	t.Setenv("AUTH_MISSING_NIL", "")
	if got := GetBoolDefault("auth.missing_nil", true); !got {
		t.Errorf("GetBoolDefault with nil instance = %v, want true", got)
	}
	t.Setenv("AUTH_MISSING_NIL", "false")
	if got := GetBoolDefault("auth.missing_nil", true); got {
		t.Errorf("GetBoolDefault env override with nil instance = %v, want false", got)
	}
}

func TestGetStringTrimmedDefault(t *testing.T) {
	prev := instance
	t.Cleanup(func() { instance = prev })

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	yamlContent := `
auth:
  google:
    client_id: "  yaml-client-id  "
`
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	data, err := loadFile(cfgPath)
	if err != nil {
		t.Fatalf("loadFile failed: %v", err)
	}
	instance = &Config{data: data}

	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "   ")
	if got := GetStringTrimmed("auth.google.client_id"); got != "yaml-client-id" {
		t.Errorf("whitespace env shadowed YAML: got %q, want yaml-client-id", got)
	}
	t.Setenv("AUTH_GOOGLE_CLIENT_ID", "  env-client-id  ")
	if got := GetStringTrimmed("auth.google.client_id"); got != "env-client-id" {
		t.Errorf("env override failed: got %q, want env-client-id", got)
	}
}
