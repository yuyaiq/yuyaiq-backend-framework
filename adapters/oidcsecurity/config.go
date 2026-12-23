// Package oidcsecurity authenticates explicitly profiled signed JWT access
// tokens. It does not issue credentials or decide business permissions.
package oidcsecurity

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

// Profile is an explicit, mutually exclusive access-token policy per issuer.
type Profile uint8

const (
	// RFC9068 accepts at+jwt and application/at+jwt signed access tokens.
	RFC9068 Profile = iota + 1
	// BearerClaim requires typ=JWT in the header and a signed typ=Bearer.
	// Select it only for an issuer known to reserve this claim for access tokens.
	BearerClaim
)

// Config names a trusted HTTPS issuer, expected API audience and exact JWKS
// path at that same issuer origin. Configuration is copied by New.
type Config struct {
	Issuer, Audience, JWKSPath string
	Algorithms                 []string
	Profile                    Profile
	RootCAFile                 string
	// Optional issuer-controlled claims. Missing claims yield unspecified kind
	// or no external tenant. Kind values are exactly human or workload.
	TenantClaim, KindClaim                                           string
	Timeout, KeyTTL, RefreshMinInterval, ClockSkew, MaxTokenLifetime time.Duration
	MaxTokenBytes, MaxResponseBytes                                  int
}

type Adapter struct {
	cfg            Config
	algorithms     []jose.SignatureAlgorithm
	metadata, jwks string
	client         *http.Client
	lifetime       context.Context
	cancel         context.CancelFunc

	mu          sync.Mutex
	closed      bool
	snapshot    *keySet
	job         *refresh
	nextRefresh time.Time
	lastFailed  bool
}

var _ security.Authenticator = (*Adapter)(nil)

// New validates configuration without contacting the issuer. The first valid
// looking request hydrates the key cache; subsequent requests reuse it.
func New(c Config) (*Adapter, error) {
	u, err := url.Parse(c.Issuer)
	if err != nil || !identifier(c.Issuer, 2048) || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.String() != c.Issuer || strings.Contains(c.Issuer, "#") ||
		(u.Path != "" && !literalPath(u.Path)) || !literalPath(c.JWKSPath) ||
		!identifier(c.Audience, 512) || (c.Profile != RFC9068 && c.Profile != BearerClaim) ||
		!optionalClaim(c.TenantClaim) || !optionalClaim(c.KindClaim) ||
		(c.TenantClaim != "" && c.TenantClaim == c.KindClaim) ||
		len(c.Algorithms) == 0 || len(c.Algorithms) > 3 {
		return nil, security.ErrInvalidConfiguration
	}
	if c.JWKSPath == u.Path+"/.well-known/openid-configuration" {
		return nil, security.ErrInvalidConfiguration
	}
	seen := map[string]bool{}
	algorithms := make([]jose.SignatureAlgorithm, 0, len(c.Algorithms))
	for _, algo := range c.Algorithms {
		if seen[algo] || (algo != "RS256" && algo != "PS256" && algo != "ES256") {
			return nil, security.ErrInvalidConfiguration
		}
		seen[algo] = true
		algorithms = append(algorithms, jose.SignatureAlgorithm(algo))
	}
	c.Algorithms = nil // no alias of the caller's slice
	if c.Timeout == 0 {
		c.Timeout = 3 * time.Second
	}
	if c.KeyTTL == 0 {
		c.KeyTTL = 5 * time.Minute
	}
	if c.RefreshMinInterval == 0 {
		c.RefreshMinInterval = 5 * time.Second
	}
	if c.MaxTokenLifetime == 0 {
		c.MaxTokenLifetime = time.Hour
	}
	if c.MaxTokenBytes == 0 {
		c.MaxTokenBytes = 4096
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = 128 * 1024
	}
	if c.Timeout < time.Millisecond || c.Timeout > 30*time.Second ||
		c.KeyTTL < time.Millisecond || c.KeyTTL > time.Hour ||
		c.RefreshMinInterval < time.Millisecond || c.RefreshMinInterval > c.KeyTTL ||
		c.ClockSkew < 0 || c.ClockSkew > 30*time.Second ||
		c.MaxTokenLifetime < time.Second || c.MaxTokenLifetime > 24*time.Hour ||
		c.MaxTokenBytes < 256 || c.MaxTokenBytes > 16*1024 ||
		c.MaxResponseBytes < 64 || c.MaxResponseBytes > 512*1024 {
		return nil, security.ErrInvalidConfiguration
	}
	tr, err := tlsconfig.Transport(tlsconfig.ClientConfig{RootCAFile: c.RootCAFile, HandshakeTimeout: c.Timeout})
	if err != nil {
		return nil, security.ErrInvalidConfiguration
	}
	tr.MaxResponseHeaderBytes = 32 * 1024
	tr.DisableCompression = true
	tr.MaxConnsPerHost = 2
	tr.MaxIdleConnsPerHost = 2
	lifetime, cancel := context.WithCancel(context.Background())
	pinned := *u
	pinned.Path = c.JWKSPath
	return &Adapter{
		cfg: c, algorithms: algorithms, metadata: c.Issuer + "/.well-known/openid-configuration", jwks: pinned.String(),
		client:   &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		lifetime: lifetime, cancel: cancel,
	}, nil
}

func literalPath(p string) bool {
	if len(p) > 1024 || !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p {
		return false
	}
	for _, c := range p {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("/-._~", c)) {
			return false
		}
	}
	return true
}

func optionalClaim(s string) bool {
	if s == "" {
		return true
	}
	if len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	switch s {
	case "iss", "aud", "exp", "iat", "nbf", "sub", "typ", "jti", "client_id", "azp", "nonce", "sid", "cnf", "scope", "groups", "roles", "realm_access", "resource_access":
		return false
	}
	return true
}

// Bindings exposes authentication only. Operation and resource ports are nil.
func (a *Adapter) Bindings() security.Bindings {
	return security.Bindings{Authenticator: a}
}

// Close invalidates cached keys and stops any refresh. It is idempotent.
func (a *Adapter) Close() {
	if a == nil || a.cancel == nil {
		return
	}
	a.mu.Lock()
	a.closed = true
	a.snapshot = nil
	work := a.job
	a.cancel()
	a.mu.Unlock()
	if work != nil {
		<-work.done
	}
	a.client.CloseIdleConnections()
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return security.ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(security.ErrUnavailable, err)
	}
	return nil
}

// CompositionAuthentication exposes exact nonsecret configuration metadata.
// The caller must independently trust the configured issuer and endpoint.
func (a *Adapter) CompositionAuthentication() (string, string) {
	return a.cfg.Issuer, a.metadata
}
