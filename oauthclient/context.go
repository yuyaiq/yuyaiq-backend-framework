package oauthclient

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/url"
	"slices"
	"strings"
)

// The non-zero-sized marker distinguishes independently constructed configs,
// even when their public IDs happen to match. Copying a Config preserves it.
type clientBinding struct{ reserved byte }

// AuthorizationContext is an immutable binding produced at authorization
// initiation by trusted application code. The future flow must retain it with
// the original transaction (including state/PKCE); never recreate it from
// callback parameters. It is not a session or a replay-prevention mechanism.
type AuthorizationContext struct {
	binding     *clientBinding
	redirectURI string
	scopes      []string
	resource    string
	challenge   string
}

// BindAuthorization validates the exact registered callback selected by the
// application. It does not generate a URL or contact the provider.
func (c Config) BindAuthorization(redirectURI string, scopes []string, resource string) (AuthorizationContext, error) {
	if !c.profile.SupportsGrant(AuthorizationCode) {
		return AuthorizationContext{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	if !slices.Contains(c.identity.RedirectURIs, redirectURI) {
		return AuthorizationContext{}, NewFailure(TrustPolicyViolation, NotDispatched)
	}
	if c.profile.protocol == OIDC && !slices.Contains(scopes, "openid") {
		return AuthorizationContext{}, NewFailure(InvalidGrant, NotDispatched)
	}
	if err := c.selection(scopes, resource); err != nil {
		return AuthorizationContext{}, err
	}
	return AuthorizationContext{binding: c.binding, redirectURI: redirectURI, scopes: slices.Clone(scopes), resource: resource}, nil
}

// BindAuthorizationS256 binds the exact base64url SHA-256 challenge sent by
// the trusted initiator. Retain this context with the original transaction.
// Unlike BindAuthorization, the result is eligible for operational code exchange.
func (c Config) BindAuthorizationS256(redirectURI string, scopes []string, resource, challenge string) (AuthorizationContext, error) {
	a, err := c.BindAuthorization(redirectURI, scopes, resource)
	if err != nil {
		return AuthorizationContext{}, err
	}
	if len(challenge) != 43 {
		return AuthorizationContext{}, NewFailure(InvalidGrant, NotDispatched)
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(challenge)
	if err != nil || len(decoded) != sha256.Size {
		return AuthorizationContext{}, NewFailure(InvalidGrant, NotDispatched)
	}
	a.challenge = challenge
	return a, nil
}

func (a AuthorizationContext) verifiesPKCE(verifier string) bool {
	digest := sha256.Sum256([]byte(verifier))
	return subtle.ConstantTimeCompare([]byte(a.challenge), []byte(base64.RawURLEncoding.EncodeToString(digest[:]))) == 1
}

// validRedirectURI checks syntax, never normalizes the registered string.
// Exact comparison preserves query order, escaping, case and explicit port.
func validRedirectURI(raw string) bool {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "https://") || strings.ContainsAny(raw, "#\\") {
		return false
	}
	for _, c := range raw {
		if c < 33 || c > 126 {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" {
		return false
	}
	q, err := url.QueryUnescape(u.RawQuery)
	if err != nil {
		return false
	}
	for _, s := range []string{u.Path, q} {
		for _, c := range s {
			if c < 32 || c == 127 || c == '\\' {
				return false
			}
		}
	}
	_, _, ok := endpointURL("https://" + u.Host)
	return ok
}

func subsetScopes(sub, super []string) bool {
	for _, s := range sub {
		if !slices.Contains(super, s) {
			return false
		}
	}
	return true
}
func sameScopes(a, b []string) bool {
	return len(a) == len(b) && validSet(a, validScope) && subsetScopes(a, b)
}

// ScopeField separates omitted scope (zero value) from an explicitly supplied
// nonempty set. A future parser must preserve presence before normalization.
type ScopeField struct {
	Present bool
	Values  []string
}

// ResponseContext is a validated, immutable snapshot for one operation.
// It must be used only with that operation's actual provider response.
type ResponseContext struct {
	binding                *clientBinding
	grant                  Grant
	budget, refreshCeiling []string
	resource               string
}

// GrantedScopes records confirmed effective access-token scopes and, separately,
// the original refresh authority. Scoped refresh can narrow the new access
// token without changing the authority of an optional successor refresh token
// (RFC 6749 §6). An application requiring a lasting reduction must request it
// again or obtain a new grant. The trusted adapter must pair this record with
// the corresponding refresh credential; no persistence is implemented here.
type GrantedScopes struct {
	binding                   *clientBinding
	effective, refreshCeiling []string
	resource                  string
}

func (g GrantedScopes) Effective() []string { return slices.Clone(g.effective) }

func (c Config) AcquisitionResponseContext(r AcquisitionRequest) (ResponseContext, error) {
	if err := c.ValidateAcquisition(r); err != nil {
		return ResponseContext{}, err
	}
	return ResponseContext{binding: c.binding, grant: r.Grant, budget: slices.Clone(r.Scopes), resource: r.Resource}, nil
}

func (c Config) RefreshResponseContext(r RefreshRequest) (ResponseContext, error) {
	if err := c.ValidateRefresh(r); err != nil {
		return ResponseContext{}, err
	}
	budget := r.Scopes
	if budget == nil {
		budget = r.OriginalGrant.refreshCeiling
	}
	return ResponseContext{binding: c.binding, grant: RefreshToken, budget: slices.Clone(budget), refreshCeiling: slices.Clone(r.OriginalGrant.refreshCeiling), resource: r.OriginalGrant.resource}, nil
}

// ValidateResponse accepts only effective scopes bounded by both the profile
// and the operation. It does not authenticate raw provider data or ID tokens.
// Omitted scope uses the known operation budget; an unknown server default is
// not presumed authorized. A validation failure does not prove no remote effects.
func (c Config) ValidateResponse(ctx ResponseContext, r TokenResponse) (GrantedScopes, error) {
	invalid := NewFailure(InvalidProviderResponse, AmbiguousOutcome)
	grant := ctx.grant
	if ctx.binding == nil || ctx.binding != c.binding || !c.profile.SupportsGrant(grant) ||
		r.ProviderID != c.profile.id || r.ClientID != c.identity.ID ||
		r.AccessToken.Empty() || r.Type != Bearer ||
		((grant == ClientCredentials || !c.profile.SupportsGrant(RefreshToken)) && !r.RefreshToken.Empty()) ||
		(grant == ClientCredentials && !r.IDToken.Empty()) ||
		(grant == AuthorizationCode && c.profile.protocol == OIDC && r.IDToken.Empty()) ||
		(c.profile.protocol != OIDC && !r.IDToken.Empty()) {
		return GrantedScopes{}, invalid
	}
	effective := ctx.budget
	if r.Scopes.Present {
		if len(r.Scopes.Values) == 0 || !validSet(r.Scopes.Values, validScope) || !subsetScopes(r.Scopes.Values, ctx.budget) {
			return GrantedScopes{}, invalid
		}
		effective = r.Scopes.Values
	} else if r.Scopes.Values != nil || len(effective) == 0 {
		return GrantedScopes{}, invalid
	}
	if c.selection(effective, "") != nil {
		return GrantedScopes{}, invalid
	}
	var ceiling []string
	switch grant {
	case AuthorizationCode:
		if !r.RefreshToken.Empty() {
			ceiling = effective
		}
	case RefreshToken:
		ceiling = ctx.refreshCeiling
	}
	out := GrantedScopes{effective: slices.Clone(effective), refreshCeiling: slices.Clone(ceiling)}
	// A response without refresh authority must not authorize a future refresh.
	if len(ceiling) != 0 {
		out.binding = c.binding
		out.resource = ctx.resource
	}
	return out, nil
}
