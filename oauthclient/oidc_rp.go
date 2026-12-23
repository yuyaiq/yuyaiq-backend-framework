package oauthclient

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// IDTokenVerifier is trusted RP-specific verification. The implementation must
// bind the exact issuer and client, verify a signature, claims and nonce, and
// check at_hash when present. It must not log the supplied credentials.
type IDTokenVerifier interface {
	Issuer() string
	Audience() string
	Verify(ctx context.Context, raw, nonce, accessToken string) (subject string, err error)
}

// OIDCRelyingParty selects the confidential, pinned Code+PKCE profile only.
// It exposes no Refresh or Token Exchange capability.
type OIDCRelyingParty struct {
	ops    *Operations
	verify IDTokenVerifier
}

type OIDCLogin struct {
	Issuer      string
	Subject     string
	AccessToken Secret
	ExpiresAt   time.Time
}

func NewOIDCRelyingParty(cfg Config, credentials CredentialResolver, options OperationOptions, verify IDTokenVerifier) (*OIDCRelyingParty, error) {
	if cfg.profile.Protocol() != OIDC || cfg.auth.Method != ClientSecretBasic || !cfg.profile.SupportsGrant(AuthorizationCode) ||
		cfg.profile.SupportsGrant(RefreshToken) || verify == nil || verify.Issuer() != cfg.profile.Issuer() || verify.Audience() != cfg.identity.ID {
		return nil, NewFailure(UnsupportedCapability, NotDispatched)
	}
	o, err := newOperations(cfg, credentials, options, OIDC)
	if err != nil {
		return nil, err
	}
	return &OIDCRelyingParty{o, verify}, nil
}

func (p *OIDCRelyingParty) Issuer() string { return p.ops.cfg.profile.Issuer() }

// AuthorizationURL builds a pinned HTTPS request. The caller must bind the
// returned context, state, nonce and verifier to a browser transaction.
func (p *OIDCRelyingParty) AuthorizationURL(redirect string, scopes []string, resource, state, nonce, challenge string) (string, AuthorizationContext, error) {
	if p == nil || p.ops == nil || !identifier(state) || !identifier(nonce) || len(state) < 32 || len(nonce) < 32 {
		return "", AuthorizationContext{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	c := p.ops.cfg
	b, err := c.BindAuthorizationS256(redirect, scopes, resource, challenge)
	if err != nil {
		return "", AuthorizationContext{}, err
	}
	raw, _ := c.profile.Endpoint(AuthorizationEndpoint)
	u, err := url.Parse(raw)
	if err != nil {
		return "", AuthorizationContext{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	q := url.Values{"response_type": {"code"}, "client_id": {c.identity.ID}, "redirect_uri": {redirect}, "response_mode": {"query"},
		"state": {state}, "nonce": {nonce}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	setScope(q, b.scopes)
	setResource(q, b.resource)
	u.RawQuery = q.Encode()
	return u.String(), b, nil
}

// FederatedLoginVerifier optionally verifies an OP session identifier in the
// same ID token validation that yields the subject. Legacy verifiers are unchanged.
type FederatedLoginVerifier interface {
	IDTokenVerifier
	VerifyFederatedLogin(context.Context, string, string, string) (subject, sid string, err error)
}

func (p *OIDCRelyingParty) ClientID() string { return p.ops.cfg.identity.ID }
func (p *OIDCRelyingParty) SupportsFederatedLogin() bool {
	_, ok := p.verify.(FederatedLoginVerifier)
	return ok
}

func (p *OIDCRelyingParty) Complete(ctx context.Context, r AcquisitionRequest, nonce string) (OIDCLogin, error) {
	return p.complete(ctx, r, nonce, nil)
}

func (p *OIDCRelyingParty) CompleteFederated(ctx context.Context, r AcquisitionRequest, nonce string) (OIDCLogin, string, error) {
	var sid string
	if p == nil || !p.SupportsFederatedLogin() {
		return OIDCLogin{}, "", NewFailure(UnsupportedCapability, NotDispatched)
	}
	v, err := p.complete(ctx, r, nonce, &sid)
	if err != nil {
		return OIDCLogin{}, "", err
	}
	return v, sid, nil
}

func (p *OIDCRelyingParty) complete(ctx context.Context, r AcquisitionRequest, nonce string, sid *string) (OIDCLogin, error) {
	if p == nil || p.ops == nil || r.Grant != AuthorizationCode || !identifier(nonce) || len(nonce) < 32 {
		return OIDCLogin{}, NewFailure(InvalidGrant, NotDispatched)
	}
	o := p.ops
	if err := o.ready(ctx); err != nil {
		return OIDCLogin{}, err
	}
	b, err := o.cfg.AcquisitionResponseContext(r)
	if err != nil {
		return OIDCLogin{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}}
	if err = setCodeForm(form, r); err != nil {
		return OIDCLogin{}, err
	}
	setResource(form, b.resource)
	ctx, cancel := context.WithTimeout(ctx, o.cfg.timeout)
	defer cancel()
	res, start, err := o.post(ctx, TokenEndpoint, form)
	if err != nil {
		return OIDCLogin{}, err
	}
	body, err := readOAuthBody(res, o.limit)
	if err != nil {
		return OIDCLogin{}, err
	}
	defer clear(body)
	if err = ctx.Err(); err != nil {
		return OIDCLogin{}, wireFailure(err, AmbiguousOutcome)
	}
	if res.StatusCode != http.StatusOK {
		return OIDCLogin{}, providerFailure(res, body, false, o.cfg.auth.Method)
	}
	if !jsonMedia(res) {
		return OIDCLogin{}, invalidResponse()
	}
	result, err := parseTokenProfile(body, start, o.ttl, true)
	if err != nil {
		return OIDCLogin{}, err
	}
	result.ProviderID, result.ClientID = o.cfg.profile.ID(), o.cfg.identity.ID
	if _, err = o.cfg.ValidateResponse(b, result); err != nil {
		return OIDCLogin{}, err
	}
	var sub string
	var verifyErr error
	if sid != nil {
		sub, *sid, verifyErr = p.verify.(FederatedLoginVerifier).VerifyFederatedLogin(ctx, result.IDToken.Reveal(), nonce, result.AccessToken.Reveal())
		if *sid == "" {
			return OIDCLogin{}, invalidResponse()
		}
	} else {
		sub, verifyErr = p.verify.Verify(ctx, result.IDToken.Reveal(), nonce, result.AccessToken.Reveal())
	}
	if err = ctx.Err(); err != nil {
		return OIDCLogin{}, wireFailure(err, AmbiguousOutcome)
	}
	if verifyErr != nil || sub == "" || result.ExpiresAt.IsZero() || !o.now().Before(result.ExpiresAt) {
		return OIDCLogin{}, invalidResponse()
	}
	return OIDCLogin{o.cfg.profile.Issuer(), sub, result.AccessToken, result.ExpiresAt}, nil
}

// AccessRevoker offers only the explicitly configured revocation endpoint of
// this RP/client. It does not add the authority to revoke refresh credentials.
func (p *OIDCRelyingParty) AccessRevoker() (Revoker, bool) {
	if p == nil || p.ops == nil {
		return nil, false
	}
	if endpoint, ok := p.ops.cfg.profile.Endpoint(RevocationEndpoint); !ok || endpoint == "" {
		return nil, false
	}
	return oidcAccessRevoker{p.ops}, true
}

type oidcAccessRevoker struct{ ops *Operations }

func (r oidcAccessRevoker) Revoke(ctx context.Context, req RevocationRequest) error {
	if req.Hint != HintAccess {
		return NewFailure(UnsupportedCapability, NotDispatched)
	}
	return r.ops.Revoke(ctx, req)
}
