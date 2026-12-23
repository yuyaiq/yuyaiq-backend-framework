// Package introspectionsecurity authenticates access tokens through an explicit
// RFC 7662 authority. It issues no tokens and makes no authorization decisions.
package introspectionsecurity

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

// Profile is an explicit policy bound to the configured authority.
type Profile uint8

const (
	// BearerClaim trusts an operator-verified issuer guarantee that its
	// introspection response typ=Bearer is reserved for access tokens.
	// The standard token_type field alone is never sufficient.
	BearerClaim Profile = iota + 1
)

const (
	maxSecretBytes      = 4096
	evidenceLimit       = 16 * 1024
	responseHeaderLimit = 32 * 1024
)

// Config pins the trusted issuer, HTTPS endpoint and audience. SecretFile is
// a deployment-controlled absolute path to a secure local file. It is read for
// every request so a secure atomic replacement can rotate the credential.
type Config struct {
	Issuer, Endpoint, Audience, ClientID, SecretFile string
	Profile                                          Profile
	RootCAFile                                       string
	TenantClaim, KindClaim                           string
	Timeout, ClockSkew                               time.Duration
	MaxTokenBytes, MaxResponseBytes                  int
}

type Adapter struct {
	cfg      Config
	client   *http.Client
	lifetime context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex // guards admission, invalidation and the final identity decision
	closed   bool
}

var _ security.Authenticator = (*Adapter)(nil)

// New validates configuration and builds a private, direct, TLS 1.3 client.
// It does not make network calls. Secret availability is checked per request.
func New(c Config) (*Adapter, error) {
	if !httpsURL(c.Issuer, false) || !httpsURL(c.Endpoint, true) ||
		!identifier(c.Audience, 512) || !identifier(c.ClientID, 512) ||
		!identifier(c.SecretFile, 4096) || !filepath.IsAbs(c.SecretFile) ||
		filepath.Clean(c.SecretFile) != c.SecretFile || c.SecretFile == string(filepath.Separator) ||
		c.Profile != BearerClaim || !optionalClaim(c.TenantClaim) || !optionalClaim(c.KindClaim) ||
		(c.TenantClaim != "" && c.TenantClaim == c.KindClaim) {
		return nil, security.ErrInvalidConfiguration
	}
	if c.Timeout == 0 {
		c.Timeout = 3 * time.Second
	}
	if c.MaxTokenBytes == 0 {
		c.MaxTokenBytes = 4096
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = 64 * 1024
	}
	if c.Timeout < time.Millisecond || c.Timeout > 30*time.Second || c.ClockSkew < 0 || c.ClockSkew > 30*time.Second ||
		c.MaxTokenBytes < 256 || c.MaxTokenBytes > evidenceLimit || c.MaxResponseBytes < 64 || c.MaxResponseBytes > 512*1024 {
		return nil, security.ErrInvalidConfiguration
	}
	tr, err := tlsconfig.Transport(tlsconfig.ClientConfig{RootCAFile: c.RootCAFile, HandshakeTimeout: c.Timeout})
	if err != nil {
		return nil, security.ErrInvalidConfiguration
	}
	tr.Proxy = nil
	tr.DisableCompression = true
	tr.ResponseHeaderTimeout = c.Timeout
	tr.MaxResponseHeaderBytes = responseHeaderLimit
	tr.MaxConnsPerHost = 32
	tr.MaxIdleConnsPerHost = 16
	lifetime, cancel := context.WithCancel(context.Background())
	return &Adapter{cfg: c, lifetime: lifetime, cancel: cancel, client: &http.Client{
		Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func httpsURL(raw string, endpoint bool) bool {
	if !identifier(raw, 2048) || strings.ContainsAny(raw, "#?%\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawPath != "" || u.ForceQuery || u.String() != raw || (endpoint && (u.Path == "" || u.Path == "/")) {
		return false
	}
	if u.Port() != "" {
		n, err := strconv.Atoi(u.Port())
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return false
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
		if addr.Zone() != "" || strings.HasPrefix(u.Host, "[") != addr.Is6() {
			return false
		}
	} else {
		if len(u.Hostname()) > 253 || strings.HasPrefix(u.Host, "[") {
			return false
		}
		for label := range strings.SplitSeq(u.Hostname(), ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return false
			}
			for _, c := range label {
				if !asciiAlphaNum(c) && c != '-' {
					return false
				}
			}
		}
	}
	if u.Path != "" && (path.Clean(u.Path) != u.Path || !strings.HasPrefix(u.Path, "/")) {
		return false
	}
	for _, c := range u.Path {
		if !asciiAlphaNum(c) && !strings.ContainsRune("/-._~", c) {
			return false
		}
	}
	return true
}

func asciiAlphaNum(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
func identifier(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}
func optionalClaim(s string) bool {
	if s == "" {
		return true
	}
	if !identifier(s, 64) {
		return false
	}
	for _, c := range s {
		if !asciiAlphaNum(c) && c != '_' && c != '-' {
			return false
		}
	}
	switch s {
	case "active", "iss", "sub", "aud", "typ", "token_type", "exp", "nbf", "iat", "client_id", "azp", "cnf", "jti", "sid", "scope", "roles", "groups", "realm_access", "resource_access":
		return false
	}
	return true
}

// Bindings exposes authentication only; an application must compose any
// authorization capability separately.
func (a *Adapter) Bindings() security.Bindings { return security.Bindings{Authenticator: a} }

// Close invalidates the adapter and cancels admitted requests. It does not
// wait on the remote authority. Identity results linearized before invalidation
// are not revoked retroactively. Subsequent calls do not enter the transport.
func (a *Adapter) Close() {
	if a == nil || a.cancel == nil {
		return
	}
	a.mu.Lock()
	a.closed = true
	a.cancel()
	a.mu.Unlock()
	a.client.CloseIdleConnections()
}

// CompositionAuthentication exposes exact nonsecret configuration metadata.
// The caller must independently trust the configured issuer and endpoint.
func (a *Adapter) CompositionAuthentication() (string, string) {
	return a.cfg.Issuer, a.cfg.Endpoint
}
