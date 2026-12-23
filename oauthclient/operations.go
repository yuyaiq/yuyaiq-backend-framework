package oauthclient

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxResponseBytes = 64 << 10
	maxAccessTTL     = 7 * 24 * time.Hour
)

// CredentialResolver supplies a logical credential for a validated Basic request.
// Concurrent callers require a concurrency-safe resolver. Its errors are redacted.
type CredentialResolver func(context.Context, CredentialRef) (Secret, error)

// OperationOptions zero values use the built-in upper bounds. Overrides may only
// reduce them. RootCAFile optionally selects an operator-managed trust bundle.
type OperationOptions struct {
	RootCAFile        string
	MaxResponseBytes  int64
	MaxAccessTokenTTL time.Duration
	// AssertionSigner is required only for explicitly configured private_key_jwt.
	AssertionSigner ClientAssertionSigner
	AssertionKeyID  string
}

// Operations binds the three operation ports to a validated OAuth configuration.
// It holds no tokens and never retries. Use NewOperations, not a zero value.
type Operations struct {
	cfg     Config
	wire    *HTTPS
	resolve CredentialResolver
	sign    ClientAssertionSigner
	keyID   string
	limit   int64
	ttl     time.Duration
	now     func() time.Time
}

var (
	_ Acquirer  = (*Operations)(nil)
	_ Refresher = (*Operations)(nil)
	_ Revoker   = (*Operations)(nil)
)

// NewOperations is opt-in and makes no network requests or credential lookups.
// This implementation does not accept OIDC profiles.
func NewOperations(cfg Config, resolve CredentialResolver, options OperationOptions) (*Operations, error) {
	return newOperations(cfg, resolve, options, OAuth2)
}
func newOperations(cfg Config, resolve CredentialResolver, options OperationOptions, protocol Protocol) (*Operations, error) {
	if cfg.binding == nil || options.MaxResponseBytes < 0 || options.MaxResponseBytes > maxResponseBytes ||
		options.MaxAccessTokenTTL < 0 || options.MaxAccessTokenTTL > maxAccessTTL {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	if cfg.profile.Protocol() != protocol {
		return nil, NewFailure(UnsupportedCapability, NotDispatched)
	}
	if (cfg.auth.Method == ClientSecretBasic && resolve == nil) ||
		(cfg.auth.Method == PrivateKeyJWT && (resolve != nil || options.AssertionSigner == nil || !identifier(options.AssertionKeyID))) ||
		(cfg.auth.Method != PrivateKeyJWT && (options.AssertionSigner != nil || options.AssertionKeyID != "")) {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	if options.MaxResponseBytes == 0 {
		options.MaxResponseBytes = maxResponseBytes
	}
	if options.MaxAccessTokenTTL == 0 {
		options.MaxAccessTokenTTL = maxAccessTTL
	}
	wire, err := NewHTTPS(cfg, options.RootCAFile)
	if err != nil {
		return nil, err
	}
	return &Operations{cfg: cfg, wire: wire, resolve: resolve, sign: options.AssertionSigner, keyID: options.AssertionKeyID, limit: options.MaxResponseBytes, ttl: options.MaxAccessTokenTTL, now: time.Now}, nil
}

// Acquire performs Client Credentials or authorization-code exchange.
func (o *Operations) Acquire(ctx context.Context, r AcquisitionRequest) (TokenResponse, error) {
	return o.acquire(ctx, r, nil)
}

func (o *Operations) acquire(ctx context.Context, r AcquisitionRequest, capture *GrantedScopes) (TokenResponse, error) {
	if err := o.ready(ctx); err != nil {
		return TokenResponse{}, err
	}
	grant, err := o.cfg.AcquisitionResponseContext(r)
	if err != nil {
		return TokenResponse{}, err
	}
	form := make(url.Values)
	switch r.Grant {
	case ClientCredentials:
		form.Set("grant_type", "client_credentials")
		setScope(form, grant.budget)
	case AuthorizationCode:
		if err := setCodeForm(form, r); err != nil {
			return TokenResponse{}, err
		}
	default:
		return TokenResponse{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	setResource(form, grant.resource)
	return o.token(ctx, form, grant, capture)
}

// Refresh performs one protocol operation. Only a nonempty returned successor
// is a proposed replacement; omission does not remove the original credential.
// The caller must pair the correct refresh credential with its validated grant.
func (o *Operations) Refresh(ctx context.Context, r RefreshRequest) (TokenResponse, error) {
	if err := o.ready(ctx); err != nil {
		return TokenResponse{}, err
	}
	if !o.cfg.auth.Method.confidentialRefresh() {
		return TokenResponse{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	grant, err := o.cfg.RefreshResponseContext(r)
	if err != nil {
		return TokenResponse{}, err
	}
	if r.Resource != "" && r.Resource != grant.resource {
		return TokenResponse{}, NewFailure(TrustPolicyViolation, NotDispatched)
	}
	token := r.RefreshToken.Reveal()
	if !validWireCredential(token) {
		return TokenResponse{}, NewFailure(InvalidGrant, NotDispatched)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
	// Preserve omission on the wire. Only an explicit reduction is serialized.
	if r.Scopes != nil {
		setScope(form, grant.budget)
	}
	setResource(form, grant.resource)
	return o.token(ctx, form, grant, nil)
}

// Revoke returns an RFC 7009 acknowledgement, not proof of existence, session
// termination, or propagation to resource servers.
func (o *Operations) Revoke(ctx context.Context, r RevocationRequest) error {
	if err := o.ready(ctx); err != nil {
		return err
	}
	if err := o.cfg.ValidateRevocation(r); err != nil {
		return err
	}
	token := r.Token.Reveal()
	if !validWireCredential(token) {
		return NewFailure(InvalidGrant, NotDispatched)
	}
	form := url.Values{"token": {token}}
	if r.Hint != HintUnspecified {
		form.Set("token_type_hint", string(r.Hint))
	}
	ctx, cancel := context.WithTimeout(ctx, o.cfg.timeout)
	defer cancel()
	res, _, err := o.post(ctx, RevocationEndpoint, form)
	if err != nil {
		return err
	}
	body, err := readOAuthBody(res, o.limit)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return wireFailure(err, AmbiguousOutcome)
	}
	if res.StatusCode == http.StatusOK {
		return nil
	}
	return providerFailure(res, body, true, o.cfg.auth.Method)
}

func (o *Operations) ready(ctx context.Context) error {
	if o == nil || o.wire == nil || ctx == nil {
		return NewFailure(InvalidConfiguration, NotDispatched)
	}
	if err := ctx.Err(); err != nil {
		return wireFailure(err, NotDispatched)
	}
	return nil
}

func setCodeForm(form url.Values, r AcquisitionRequest) error {
	code, verifier := r.Code.Reveal(), r.PKCEVerifier.Reveal()
	if !validWireCredential(code) {
		return NewFailure(InvalidGrant, NotDispatched)
	}
	if !r.Authorization.verifiesPKCE(verifier) {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", r.Authorization.redirectURI)
	form.Set("code_verifier", verifier)
	return nil
}

func setScope(form url.Values, scopes []string) {
	if len(scopes) != 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
}
func setResource(form url.Values, resource string) {
	if resource != "" {
		form.Add("resource", resource)
	}
}

func validWireCredential(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (o *Operations) post(ctx context.Context, target Endpoint, f url.Values) (*http.Response, time.Time, error) {
	endpoint, enabled := o.cfg.profile.Endpoint(target)
	if !enabled {
		return nil, time.Time{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	var secret Secret
	switch o.cfg.auth.Method {
	case PublicClient:
		f.Set("client_id", o.cfg.identity.ID)
	case ClientSecretBasic:
		if err := ctx.Err(); err != nil {
			return nil, time.Time{}, wireFailure(err, NotDispatched)
		}
		resolved, err := o.resolve(ctx, o.cfg.auth.Credential)
		if ctx.Err() != nil {
			return nil, time.Time{}, wireFailure(ctx.Err(), NotDispatched)
		}
		if err != nil || !validWireCredential(resolved.Reveal()) {
			return nil, time.Time{}, NewFailure(InvalidCredentials, NotDispatched)
		}
		secret = resolved
	case PrivateKeyJWT:
		if target != TokenEndpoint {
			return nil, time.Time{}, NewFailure(UnsupportedCapability, NotDispatched)
		}
		assertion, err := o.clientAssertion(ctx)
		if err != nil {
			return nil, time.Time{}, err
		}
		f.Set("client_id", o.cfg.identity.ID)
		f.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		f.Set("client_assertion", assertion.Reveal())
	default:
		return nil, time.Time{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(f.Encode()))
	if err != nil {
		return nil, time.Time{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if o.cfg.auth.Method == ClientSecretBasic {
		req.SetBasicAuth(url.QueryEscape(o.cfg.identity.ID), url.QueryEscape(secret.Reveal()))
	}
	started := o.now()
	res, err := o.wire.Do(req)
	return res, started, err
}

func (o *Operations) token(ctx context.Context, form url.Values, grant ResponseContext, capture *GrantedScopes) (TokenResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, o.cfg.timeout)
	defer cancel()
	res, started, err := o.post(ctx, TokenEndpoint, form)
	if err != nil {
		return TokenResponse{}, err
	}
	body, err := readOAuthBody(res, o.limit)
	if err != nil {
		return TokenResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return TokenResponse{}, wireFailure(err, AmbiguousOutcome)
	}
	if res.StatusCode != http.StatusOK {
		return TokenResponse{}, providerFailure(res, body, false, o.cfg.auth.Method)
	}
	if !jsonMedia(res) {
		return TokenResponse{}, invalidResponse()
	}
	result, err := parseToken(body, started, o.ttl)
	if err != nil {
		return TokenResponse{}, err
	}
	result.ProviderID, result.ClientID = o.cfg.profile.ID(), o.cfg.identity.ID
	confirmed, err := o.cfg.ValidateResponse(grant, result)
	if err != nil {
		return TokenResponse{}, err
	}
	if err := ctx.Err(); err != nil {
		return TokenResponse{}, wireFailure(err, AmbiguousOutcome)
	}
	if !result.ExpiresAt.IsZero() && !o.now().Before(result.ExpiresAt) {
		return TokenResponse{}, invalidResponse()
	}
	if capture != nil {
		*capture = confirmed
	}
	return result, nil
}
