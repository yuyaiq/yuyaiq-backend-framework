package foundation

import (
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) { v, ok := values[key]; return v, ok }
}

func TestHTTPConfiguration(t *testing.T) {
	cfg, err := LoadHTTP(env(nil))
	if err != nil || cfg != DefaultHTTP() || cfg.Addr != "127.0.0.1:8080" {
		t.Fatalf("defaults: %#v, %v", cfg, err)
	}
	cfg, err = LoadHTTP(env(map[string]string{"YBF_ADDR": "[::1]:9000", "YBF_HTTP_DRAIN_TIMEOUT": "900ms", "YBF_HTTP_MAX_HEADER_BYTES": "4096"}))
	if err != nil || cfg.Addr != "[::1]:9000" || cfg.Server.DrainTimeout != 900*time.Millisecond || cfg.Server.MaxHeaderBytes != 4096 {
		t.Fatalf("overrides: %#v, %v", cfg, err)
	}
}

func TestInvalidHTTPConfigurationDoesNotEchoValues(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"YBF_ADDR", "sensitive.invalid:4294967296"},
		{"YBF_ADDR", ""},
		{"YBF_HTTP_IDLE_TIMEOUT", "sensitive"},
		{"YBF_HTTP_DRAIN_TIMEOUT", "-1s"},
		{"YBF_HTTP_MAX_HEADER_BYTES", "sensitive"},
		{"YBF_HTTP_READ_HEADER_TIMEOUT", "6s"},
	} {
		t.Run(tc.key+"/"+tc.value, func(t *testing.T) {
			_, err := LoadHTTP(env(map[string]string{tc.key: tc.value}))
			if err == nil || !strings.Contains(err.Error(), tc.key) || (tc.value != "" && strings.Contains(err.Error(), tc.value)) {
				t.Fatalf("want field-only error, got %v", err)
			}
		})
	}
}
