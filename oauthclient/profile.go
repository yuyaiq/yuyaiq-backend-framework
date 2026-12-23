package oauthclient

import (
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Protocol uint8

const (
	OAuth2 Protocol = iota + 1
	OIDC
)

type Grant uint8

const (
	AuthorizationCode Grant = iota + 1
	ClientCredentials
	RefreshToken
)

type AuthMethod uint8

const (
	PublicClient AuthMethod = iota + 1
	ClientSecretBasic
	PrivateKeyJWT
)

type Endpoint uint8

const (
	AuthorizationEndpoint Endpoint = iota + 1
	TokenEndpoint
	RevocationEndpoint
	DiscoveryEndpoint
)

// ProfileSpec declares a trusted operator's policy. Metadata from an issuer is
// not an allowlist. DiscoveryURL is an optional, explicitly trusted URL, not
// an instruction to fetch metadata on initialization. A future adapter must
// verify returned issuer and metadata before constructing another profile.
type ProfileSpec struct {
	ID                                                      string
	Protocol                                                Protocol
	Issuer                                                  string
	AuthorizationURL, TokenURL, RevocationURL, DiscoveryURL string
	AllowedOrigins                                          []string
	Grants                                                  []Grant
	ClientAuthentication                                    []AuthMethod
	Scopes                                                  []string
	Resources                                               []string
	PKCES256                                                bool
}

type Profile struct {
	id, issuer        string
	protocol          Protocol
	endpoints         [5]string
	grants            [4]bool
	auth              [3]bool // Historical Basic fingerprint representation.
	privateKeyJWT     bool
	scopes, resources []string
}

func NewProfile(s ProfileSpec) (Profile, error) {
	invalid := NewFailure(InvalidConfiguration, NotDispatched)
	trust := NewFailure(TrustPolicyViolation, NotDispatched)
	p := Profile{id: s.ID, issuer: s.Issuer, protocol: s.Protocol}
	if !identifier(s.ID) || (s.Protocol != OAuth2 && s.Protocol != OIDC) || len(s.AllowedOrigins) == 0 || len(s.AllowedOrigins) > 32 || len(s.Grants) == 0 || len(s.ClientAuthentication) == 0 {
		return Profile{}, invalid
	}
	origins := make(map[string]bool, len(s.AllowedOrigins))
	for _, o := range s.AllowedOrigins {
		u, origin, ok := endpointURL(o)
		if !ok || (u.Path != "" && u.Path != "/") || origins[origin] {
			return Profile{}, invalid
		}
		origins[origin] = true
	}
	for _, g := range s.Grants {
		if g < AuthorizationCode || g > RefreshToken || p.grants[g] {
			return Profile{}, invalid
		}
		p.grants[g] = true
	}
	for _, a := range s.ClientAuthentication {
		if a == PrivateKeyJWT {
			// Only explicit OAuth code + refresh profiles; not BFF, token exchange or revocation.
			if len(s.ClientAuthentication) != 1 || s.Protocol != OAuth2 || !p.grants[AuthorizationCode] ||
				!p.grants[RefreshToken] || p.grants[ClientCredentials] || s.Issuer == "" || s.RevocationURL != "" {
				return Profile{}, invalid
			}
			p.privateKeyJWT = true
			continue
		}
		if a < PublicClient || a > ClientSecretBasic || p.auth[a] {
			return Profile{}, invalid
		}
		p.auth[a] = true
	}
	code := p.grants[AuthorizationCode]
	if (!code && !p.grants[ClientCredentials]) || (p.grants[RefreshToken] && !code) ||
		(p.grants[ClientCredentials] && !p.auth[ClientSecretBasic]) ||
		(!code && p.auth[PublicClient]) ||
		code != s.PKCES256 || code != (s.AuthorizationURL != "") || s.TokenURL == "" {
		return Profile{}, invalid
	}
	if s.Issuer != "" {
		if _, _, ok := endpointURL(s.Issuer); !ok {
			return Profile{}, invalid
		}
	} else if s.Protocol == OIDC || s.DiscoveryURL != "" {
		return Profile{}, invalid
	}
	if s.Protocol == OIDC && (!code || !slices.Contains(s.Scopes, "openid")) ||
		s.Protocol == OAuth2 && slices.Contains(s.Scopes, "openid") {
		return Profile{}, invalid
	}
	if !validSet(s.Scopes, validScope) || !validSet(s.Resources, validResource) {
		return Profile{}, invalid
	}
	p.scopes = slices.Clone(s.Scopes)
	p.resources = slices.Clone(s.Resources)
	for i, raw := range []string{s.AuthorizationURL, s.TokenURL, s.RevocationURL, s.DiscoveryURL} {
		if raw == "" {
			continue
		}
		u, origin, ok := endpointURL(raw)
		if !ok {
			return Profile{}, invalid
		}
		if !origins[origin] {
			return Profile{}, trust
		}
		canonical := u.String()
		if slices.Contains(p.endpoints[:], canonical) {
			return Profile{}, invalid
		}
		p.endpoints[i+1] = canonical
	}
	if p.privateKeyJWT {
		issuer, issuerOrigin, _ := endpointURL(p.issuer)
		_, tokenOrigin, _ := endpointURL(p.endpoints[TokenEndpoint])
		if issuerOrigin != tokenOrigin || issuer.RawQuery != "" {
			return Profile{}, trust
		}
	}
	return p, nil
}
func (p Profile) ID() string         { return p.id }
func (p Profile) Protocol() Protocol { return p.protocol }

// Issuer is the exact configured identifier, not its normalized endpoint URL.
func (p Profile) Issuer() string { return p.issuer }
func (p Profile) SupportsGrant(g Grant) bool {
	return g >= AuthorizationCode && g <= RefreshToken && p.grants[g]
}
func (p Profile) SupportsAuth(a AuthMethod) bool {
	if a == PrivateKeyJWT {
		return p.privateKeyJWT
	}
	return a >= PublicClient && a <= ClientSecretBasic && p.auth[a]
}
func (p Profile) Endpoint(e Endpoint) (string, bool) {
	if e < AuthorizationEndpoint || e > DiscoveryEndpoint || p.endpoints[e] == "" {
		return "", false
	}
	return p.endpoints[e], true
}

type ClientIdentity struct {
	ID string
	// RedirectURIs are trusted, registered callback strings, not provider endpoints.
	RedirectURIs []string
}
type ClientAuth struct {
	Method     AuthMethod
	Credential CredentialRef
}

type Config struct {
	profile  Profile
	identity ClientIdentity
	auth     ClientAuth
	timeout  time.Duration
	binding  *clientBinding
}

func NewConfig(p Profile, id ClientIdentity, auth ClientAuth, timeout time.Duration) (Config, error) {
	if p.id == "" || !identifier(id.ID) || timeout < time.Millisecond || timeout > 2*time.Minute ||
		auth.Method < PublicClient || auth.Method > PrivateKeyJWT ||
		(auth.Method == PublicClient) != auth.Credential.Empty() {
		return Config{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	if !p.SupportsAuth(auth.Method) {
		return Config{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	if p.SupportsGrant(AuthorizationCode) != (len(id.RedirectURIs) != 0) ||
		!validSet(id.RedirectURIs, validRedirectURI) {
		return Config{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	id.RedirectURIs = slices.Clone(id.RedirectURIs)
	return Config{p, id, auth, timeout, new(clientBinding)}, nil
}
func (c Config) Profile() Profile { return c.profile }
func (c Config) Identity() ClientIdentity {
	id := c.identity
	id.RedirectURIs = slices.Clone(id.RedirectURIs)
	return id
}
func (c Config) Auth() ClientAuth       { return c.auth }
func (c Config) Timeout() time.Duration { return c.timeout }

func (c Config) ValidateAcquisition(r AcquisitionRequest) error {
	if r.Grant == RefreshToken || !c.profile.SupportsGrant(r.Grant) ||
		(r.Grant == ClientCredentials && c.auth.Method != ClientSecretBasic) {
		return NewFailure(UnsupportedCapability, NotDispatched)
	}
	invalid := NewFailure(InvalidGrant, NotDispatched)
	if r.Grant == AuthorizationCode {
		if r.Code.Empty() || !validVerifier(r.PKCEVerifier.Reveal()) || r.RedirectURI == "" || r.Authorization.binding == nil {
			return invalid
		}
		if r.Authorization.binding != c.binding || r.RedirectURI != r.Authorization.redirectURI ||
			!slices.Contains(c.identity.RedirectURIs, r.RedirectURI) ||
			r.Resource != r.Authorization.resource ||
			!sameScopes(r.Scopes, r.Authorization.scopes) {
			return NewFailure(TrustPolicyViolation, NotDispatched)
		}
	} else if !r.Code.Empty() || !r.PKCEVerifier.Empty() || r.RedirectURI != "" || r.Authorization.binding != nil {
		return invalid
	}
	if r.Grant == ClientCredentials && slices.Contains(r.Scopes, "openid") {
		return invalid
	}
	if r.Grant == AuthorizationCode && c.profile.protocol == OIDC && !slices.Contains(r.Scopes, "openid") {
		return invalid
	}
	return c.selection(r.Scopes, r.Resource)
}
func (c Config) ValidateRefresh(r RefreshRequest) error {
	if !c.profile.SupportsGrant(RefreshToken) {
		return NewFailure(UnsupportedCapability, NotDispatched)
	}
	if r.RefreshToken.Empty() || (r.Scopes != nil && len(r.Scopes) == 0) {
		return NewFailure(InvalidGrant, NotDispatched)
	}
	if err := c.selection(r.Scopes, r.Resource); err != nil {
		return err
	}
	if r.OriginalGrant.binding == nil || r.OriginalGrant.binding != c.binding ||
		!subsetScopes(r.Scopes, r.OriginalGrant.refreshCeiling) {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	return nil
}
func (c Config) ValidateRevocation(r RevocationRequest) error {
	if _, ok := c.profile.Endpoint(RevocationEndpoint); !ok {
		return NewFailure(UnsupportedCapability, NotDispatched)
	}
	if r.Token.Empty() || (r.Hint != HintUnspecified && r.Hint != HintAccess && r.Hint != HintRefresh) {
		return NewFailure(InvalidGrant, NotDispatched)
	}
	return nil
}
func (c Config) selection(scopes []string, resource string) error {
	if !validSet(scopes, validScope) {
		return NewFailure(InvalidGrant, NotDispatched)
	}
	for _, s := range scopes {
		if !slices.Contains(c.profile.scopes, s) {
			return NewFailure(TrustPolicyViolation, NotDispatched)
		}
	}
	if resource != "" && !slices.Contains(c.profile.resources, resource) {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	return nil
}

func identifier(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}
func validScope(s string) bool {
	return identifier(s) && !strings.ContainsAny(s, "\x22\x5c")
}
func validResource(s string) bool {
	if len(s) > 2048 || strings.ContainsAny(s, "#\\ \r\n\t") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil {
		return false
	}
	if u.Scheme == "urn" {
		return u.Opaque != "" && !u.ForceQuery && u.RawQuery == ""
	}
	_, _, ok := endpointURL(s)
	return ok
}
func validVerifier(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)) {
			return false
		}
	}
	return true
}
func validSet(values []string, valid func(string) bool) bool {
	if len(values) > 64 {
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, v := range values {
		if !valid(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

// endpointURL deliberately accepts a narrow HTTPS grammar. Exact endpoint
// matching and an operator allowlist are not a DNS/egress firewall.
func endpointURL(raw string) (*url.URL, string, bool) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#?%\\ \r\n\t") {
		return nil, "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || strings.HasSuffix(u.Host, ":") ||
		strings.ContainsAny(u.Path, "?#%\\\r\n\t") || strings.Contains(u.Path, "//") {
		return nil, "", false
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, "", false
		}
	}
	host := strings.ToLower(u.Hostname())
	if a, e := netip.ParseAddr(host); e == nil {
		if a.Zone() != "" {
			return nil, "", false
		}
		host = a.String()
	} else if strings.HasPrefix(u.Host, "[") || !dnsHost(host) {
		return nil, "", false
	}
	port := u.Port()
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, "", false
		}
	}
	if port != "" && port != "443" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	origin := "https://" + u.Host
	if u.Path == "" {
		u.Path = "/"
	}
	return u, origin, true
}
func dnsHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
