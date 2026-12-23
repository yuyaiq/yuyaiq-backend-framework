// Package otelx optionally connects YBF HTTP observation to explicit
// OpenTelemetry providers. Importing core packages does not import this module.
package otelx

import (
	"context"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config contains application-owned settings. Endpoint is an OTLP/HTTP origin,
// not a full signal path. Empty Endpoint creates no reader or exporter.
// TrustRemote is an application boundary decision; nil always starts a new
// trace and never honors external sampling or identifiers.
type Config struct {
	// TraceContext optionally forwards valid local IDs into the application logger context.
	TraceContext                                   func(context.Context, string, string) context.Context
	Service, Version, Environment, Endpoint        string
	SampleRate                                     float64
	TrustRemote                                    func(*http.Request) bool
	ExportTimeout, ExportInterval, ShutdownTimeout time.Duration
	QueueSize, BatchSize                           int
	// RemoteLogs enables only explicitly emitted operational events.
	RemoteLogs, DisableTraces, DisableMetrics bool
	// RootCAs optionally replaces system roots; it is cloned on construction.
	RootCAs *x509.CertPool
	// CredentialFile optionally supplies one bearer credential from a private
	// local file at startup. Use only with HTTPS. No environment discovery.
	CredentialFile string
	// OperationNames are application-controlled, fixed names (at most 32).
	OperationNames []string
}

func DefaultConfig(service string) Config {
	return Config{
		Service: service, SampleRate: 0.1,
		ExportTimeout: 250 * time.Millisecond, ExportInterval: 5 * time.Second,
		ShutdownTimeout: time.Second, QueueSize: 512, BatchSize: 64,
	}
}

func (c Config) validateIdentity() error {
	for _, field := range []struct {
		key, value string
		optional   bool
	}{
		{"service", c.Service, false}, {"version", c.Version, true}, {"environment", c.Environment, true},
	} {
		if field.optional && field.value == "" {
			continue
		}
		if len(field.value) == 0 || len(field.value) > 64 || strings.IndexFunc(field.value, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
		}) >= 0 {
			return errors.New("invalid telemetry " + field.key)
		}
	}
	return nil
}

func (c Config) validate() (*url.URL, error) {
	if err := c.validateIdentity(); err != nil {
		return nil, err
	}
	if c.SampleRate < 0 || c.SampleRate > 1 || math.IsNaN(c.SampleRate) {
		return nil, errors.New("telemetry sampling must be in [0,1]")
	}
	if c.ExportTimeout <= 0 || c.ExportTimeout > 30*time.Second ||
		c.ExportInterval < c.ExportTimeout || c.ExportInterval > time.Minute ||
		c.ShutdownTimeout <= 0 || c.ShutdownTimeout > 30*time.Second {
		return nil, errors.New("invalid telemetry time limits")
	}
	if c.QueueSize < 1 || c.QueueSize > 8192 || c.BatchSize < 1 || c.BatchSize > c.QueueSize {
		return nil, errors.New("invalid telemetry queue or batch size")
	}
	if c.Endpoint == "" {
		if c.RemoteLogs || c.CredentialFile != "" {
			return nil, errors.New("remote telemetry options require an endpoint")
		}
		return nil, nil
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawPath != "" || (u.Path != "" && u.Path != "/") || strings.Contains(c.Endpoint, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("telemetry endpoint must be an HTTPS origin or literal HTTP loopback")
	}
	if c.CredentialFile != "" && (u.Scheme != "https" || !filepath.IsAbs(c.CredentialFile) || filepath.Clean(c.CredentialFile) != c.CredentialFile) {
		return nil, errors.New("invalid external telemetry credential configuration")
	}
	if c.DisableTraces && c.DisableMetrics && !c.RemoteLogs {
		return nil, errors.New("telemetry endpoint has no enabled signals")
	}
	if port := u.Port(); port != "" {
		parsed, err := strconv.ParseUint(port, 10, 16)
		if err != nil || parsed == 0 {
			return nil, errors.New("invalid telemetry endpoint port")
		}
	}
	return u, nil
}
