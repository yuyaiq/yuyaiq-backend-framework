// Package foundation provides startup configuration without selecting a platform.
package foundation

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
)

// HTTPConfig contains shared transport settings. Application settings stay
// with their application; this loader does not read database URLs or secrets.
type HTTPConfig struct {
	Addr           string
	Server         httpx.ServerConfig
	StartupTimeout time.Duration
}

func DefaultHTTP() HTTPConfig {
	return HTTPConfig{Addr: "127.0.0.1:8080", StartupTimeout: 5 * time.Second, Server: httpx.ServerConfig{
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		DrainTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
	}}
}

// LoadHTTP reads explicit environment values, with no source or profile
// precedence hidden inside the library. Errors name keys but never values.
func LoadHTTP(lookup func(string) (string, bool)) (HTTPConfig, error) {
	if lookup == nil {
		return HTTPConfig{}, errors.New("HTTP configuration requires an environment source")
	}
	cfg := DefaultHTTP()
	if addr, ok := lookup("YBF_ADDR"); ok {
		cfg.Addr = addr
	}
	_, port, err := net.SplitHostPort(cfg.Addr)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || n == 0 || strings.TrimSpace(cfg.Addr) != cfg.Addr {
		return HTTPConfig{}, errors.New("YBF_ADDR must be a host:port address with a positive TCP port")
	}
	for _, field := range []struct {
		key  string
		dest *time.Duration
	}{
		{"YBF_HTTP_STARTUP_TIMEOUT", &cfg.StartupTimeout},
		{"YBF_HTTP_READ_HEADER_TIMEOUT", &cfg.Server.ReadHeaderTimeout},
		{"YBF_HTTP_READ_TIMEOUT", &cfg.Server.ReadTimeout},
		{"YBF_HTTP_WRITE_TIMEOUT", &cfg.Server.WriteTimeout},
		{"YBF_HTTP_IDLE_TIMEOUT", &cfg.Server.IdleTimeout},
		{"YBF_HTTP_DRAIN_TIMEOUT", &cfg.Server.DrainTimeout},
	} {
		if raw, ok := lookup(field.key); ok {
			duration, err := time.ParseDuration(raw)
			if err != nil || duration <= 0 {
				return HTTPConfig{}, fmt.Errorf("%s must be a positive duration", field.key)
			}
			*field.dest = duration
		}
	}
	if raw, ok := lookup("YBF_HTTP_MAX_HEADER_BYTES"); ok {
		size, err := strconv.ParseInt(raw, 10, 32)
		if err != nil || size <= 0 {
			return HTTPConfig{}, errors.New("YBF_HTTP_MAX_HEADER_BYTES must be a positive integer")
		}
		cfg.Server.MaxHeaderBytes = int(size)
	}
	if cfg.Server.ReadHeaderTimeout > cfg.Server.ReadTimeout {
		return HTTPConfig{}, errors.New("YBF_HTTP_READ_HEADER_TIMEOUT must not exceed YBF_HTTP_READ_TIMEOUT")
	}
	return cfg, nil
}
