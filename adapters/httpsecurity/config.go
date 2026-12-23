// Package httpsecurity delegates security decisions to an explicitly composed
// HTTPS authority. It supplies no policy engine and does not inspect requests
// received by the application.
package httpsecurity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

const all = security.Authentication | security.OperationAuthorization | security.ResourceAuthorization

type DecisionFormat uint8

const (
	JSONDecision DecisionFormat = iota + 1
	StatusDecision
)

// AuthorizationEndpoint is disabled when Path is empty and all other fields
// are zero. ForwardBearer requires this same adapter's authentication port.
type AuthorizationEndpoint struct {
	Path          string
	Format        DecisionFormat
	ForwardBearer bool
	// DelegateIdentity sends trusted identity without its Bearer. It is
	// exclusive with ForwardBearer and requires technical authentication.
	DelegateIdentity bool
	// IdentitySource pins the independent adapter allowed to authenticate
	// delegated identity. Nil means this adapter's own authentication port.
	IdentitySource *Adapter
}

type Config struct {
	Origin             string
	Authority          string
	AuthenticationPath string
	Operation          AuthorizationEndpoint
	Resource           AuthorizationEndpoint
	// Declared is the remote contract explicitly asserted by the integrator.
	Declared                   security.Capabilities
	RequireTechnicalCredential bool
	Timeout                    time.Duration
	// MaxResponseBytes defaults to 8192 and never exceeds 65536.
	MaxResponseBytes int
	// TLS uses the URL hostname and TLS 1.3 only. ServerName overrides and
	// TLS 1.2 are not permitted by this adapter.
	TLS tlsconfig.ClientConfig
}

type CapabilityReport struct {
	Implemented, Configured, Declared, Verified security.Capabilities
}

type CredentialSource func(context.Context) (string, error)

type Adapter struct {
	cfg                       Config
	auth, operation, resource string
	credential                CredentialSource
	client                    *http.Client
	capabilities              CapabilityReport
	composed                  security.Capabilities
}

// New validates composition, not remote interoperability. Verified in
// Capabilities remains zero: only deployment-specific integration tests can
// attest these profiles. New never dials an authority.
func New(cfg Config, source CredentialSource, required security.Capabilities) (*Adapter, error) {
	return newAdapter(cfg, source, required, 0)
}

// NewWithComposedIdentity opts the selected authorization ports into the Core
// request-bound grant. It requires DelegateIdentity and authenticated technical
// transport, forbids ForwardBearer and IdentitySource for those ports, and leaves
// legacy New and its configuration shape unchanged.
func NewWithComposedIdentity(cfg Config, source CredentialSource, required, delegated security.Capabilities) (*Adapter, error) {
	if delegated == 0 || delegated & ^(security.OperationAuthorization|security.ResourceAuthorization) != 0 {
		return nil, security.ErrInvalidConfiguration
	}
	return newAdapter(cfg, source, required, delegated)
}

func newAdapter(cfg Config, source CredentialSource, required, delegated security.Capabilities) (*Adapter, error) {
	origin, ok := trustedOrigin(cfg.Origin)
	if !ok || !identifier(cfg.Authority) || cfg.Timeout <= 0 || cfg.Timeout > time.Minute ||
		cfg.MaxResponseBytes < 0 || cfg.MaxResponseBytes > 65536 ||
		cfg.RequireTechnicalCredential != (source != nil) || cfg.TLS.ServerName != "" ||
		(cfg.TLS.MinVersion != 0 && cfg.TLS.MinVersion != tls.VersionTLS13) || required & ^all != 0 || cfg.Declared & ^all != 0 {
		return nil, security.ErrInvalidConfiguration
	}
	if cfg.MaxResponseBytes == 0 {
		cfg.MaxResponseBytes = 8192
	}
	if cfg.TLS.HandshakeTimeout == 0 || cfg.TLS.HandshakeTimeout > cfg.Timeout {
		cfg.TLS.HandshakeTimeout = cfg.Timeout
	}
	var enabled security.Capabilities
	if cfg.AuthenticationPath != "" {
		enabled |= security.Authentication
		minimum, _ := json.Marshal(wireIdentity{Authority: cfg.Authority, Subject: "x"})
		if cfg.MaxResponseBytes < len(minimum) {
			return nil, security.ErrInvalidConfiguration
		}
	}
	used := make(map[string]bool, 3)
	for _, endpoint := range []AuthorizationEndpoint{{Path: cfg.AuthenticationPath}, cfg.Operation, cfg.Resource} {
		if endpoint.Path == "" {
			if endpoint != (AuthorizationEndpoint{}) {
				return nil, security.ErrInvalidConfiguration
			}
			continue
		}
		if !literalPath(endpoint.Path) || used[endpoint.Path] || (endpoint.ForwardBearer && cfg.AuthenticationPath == "") {
			return nil, security.ErrInvalidConfiguration
		}
		used[endpoint.Path] = true
	}
	for _, v := range []struct {
		e          AuthorizationEndpoint
		capability security.Capabilities
	}{
		{cfg.Operation, security.OperationAuthorization}, {cfg.Resource, security.ResourceAuthorization},
	} {
		if v.e.Path == "" {
			if delegated&v.capability != 0 {
				return nil, security.ErrInvalidConfiguration
			}
			continue
		}
		if v.e.ForwardBearer == v.e.DelegateIdentity ||
			(v.e.IdentitySource != nil && (!v.e.DelegateIdentity ||
				v.e.IdentitySource.auth == "" || v.e.IdentitySource.cfg.Authority != cfg.Authority)) ||
			(delegated&v.capability != 0 && (!v.e.DelegateIdentity || v.e.IdentitySource != nil)) ||
			(v.e.DelegateIdentity && delegated&v.capability == 0 && v.e.IdentitySource == nil && cfg.AuthenticationPath == "") ||
			(v.e.DelegateIdentity && source == nil && (cfg.TLS.CertFile == "" || cfg.TLS.KeyFile == "")) {
			return nil, security.ErrInvalidConfiguration
		}
		if v.e.Format != JSONDecision && v.e.Format != StatusDecision {
			return nil, security.ErrUnsupportedCapability
		}
		if v.e.Format == JSONDecision && cfg.MaxResponseBytes < len(`{"decision":"deny"}`) {
			return nil, security.ErrInvalidConfiguration
		}
		enabled |= v.capability
	}
	if enabled == 0 {
		return nil, security.ErrInvalidConfiguration
	}
	if enabled & ^cfg.Declared != 0 || required & ^enabled != 0 {
		return nil, security.ErrUnsupportedCapability
	}

	transport, err := tlsconfig.Transport(cfg.TLS)
	if err != nil {
		return nil, security.ErrInvalidConfiguration
	}
	// Restrict the replay behavior of the stdlib by using HTTP/1 only.
	transport.Protocols = new(http.Protocols)
	transport.Protocols.SetHTTP1(true)
	transport.ForceAttemptHTTP2 = false
	transport.DisableCompression = true
	transport.MaxResponseHeaderBytes = 8192
	transport.MaxConnsPerHost = 64
	transport.ResponseHeaderTimeout = cfg.Timeout
	transport.DialContext = (&net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}).DialContext
	endpoint := func(path string) string {
		if path == "" {
			return ""
		}
		u := origin
		u.Path = path
		return u.String()
	}
	return &Adapter{
		cfg: cfg, composed: delegated, credential: source, auth: endpoint(cfg.AuthenticationPath), operation: endpoint(cfg.Operation.Path), resource: endpoint(cfg.Resource.Path),
		capabilities: CapabilityReport{Implemented: all, Configured: enabled, Declared: cfg.Declared},
		client:       &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (a *Adapter) Capabilities() CapabilityReport { return a.capabilities }

func (a *Adapter) Bindings() security.Bindings {
	var b security.Bindings
	if a.auth != "" {
		b.Authenticator = a
	}
	if a.operation != "" {
		b.OperationAuthorizer = a
	}
	if a.resource != "" {
		b.ResourceAuthorizer = a
	}
	return b
}

func (a *Adapter) CloseIdleConnections() { a.client.CloseIdleConnections() }

func trustedOrigin(raw string) (url.URL, bool) {
	if len(raw) > 512 || strings.ContainsAny(raw, "\\%?#") {
		return url.URL{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		u.RawPath != "" || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return url.URL{}, false
	}
	h := u.Hostname()
	if strings.HasPrefix(u.Host, "[") && !strings.Contains(h, ":") {
		return url.URL{}, false
	}
	if net.ParseIP(h) == nil {
		if len(strings.TrimSuffix(h, ".")) > 253 {
			return url.URL{}, false
		}
		for _, v := range strings.Split(strings.TrimSuffix(h, "."), ".") {
			if len(v) == 0 || len(v) > 63 || v[0] == '-' || v[len(v)-1] == '-' {
				return url.URL{}, false
			}
			for i := range len(v) {
				c := v[i]
				if !alnum(c) && c != '-' {
					return url.URL{}, false
				}
			}
		}
	}
	if port := u.Port(); port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return url.URL{}, false
		}
	}
	return *u, true
}

func literalPath(p string) bool {
	if len(p) < 2 || len(p) > 256 || p[0] != '/' {
		return false
	}
	for _, v := range strings.Split(p[1:], "/") {
		if v == "" || v == "." || v == ".." {
			return false
		}
		for i := range len(v) {
			c := v[i]
			if !alnum(c) && !strings.ContainsRune("-._~", rune(c)) {
				return false
			}
		}
	}
	return true
}

func alnum(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' }

// CompositionAuthentication exposes nonsecret metadata for exact instance binding.
func (a *Adapter) CompositionAuthentication() (string, string) {
	return a.cfg.Authority, a.auth
}

// CompositionAuthorization describes a locally configured port, not a
// verified remote capability. Legacy independent IdentitySource bindings
// remain supported through their existing API, not through NativeEvidence.
func (a *Adapter) CompositionAuthorization(c security.Capabilities) (string, string, security.DelegationMechanism) {
	var endpoint AuthorizationEndpoint
	var destination string
	switch c {
	case security.OperationAuthorization:
		endpoint, destination = a.cfg.Operation, a.operation
	case security.ResourceAuthorization:
		endpoint, destination = a.cfg.Resource, a.resource
	default:
		return "", "", 0
	}
	if destination == "" || endpoint.IdentitySource != nil && endpoint.IdentitySource != a {
		return "", "", 0
	}
	if a.composed&c != 0 {
		return a.cfg.Authority, destination, security.VerifiedIdentityHTTPS
	}
	return a.cfg.Authority, destination, security.NativeEvidence
}
