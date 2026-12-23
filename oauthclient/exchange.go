// RFC 8693 uses a separate contract so exchange results cannot become
// authorization-code grants or implicitly obtain refresh authority.
package oauthclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"

// ExchangeTokenType identifies the representation, not how to use it.
type ExchangeTokenType string

const (
	ExchangeAccessToken ExchangeTokenType = "urn:ietf:params:oauth:token-type:access_token"
	ExchangeJWT         ExchangeTokenType = "urn:ietf:params:oauth:token-type:jwt"
)

type ExchangeToken struct {
	Value Secret
	Type  ExchangeTokenType
}

type ExchangeRequest struct {
	Subject ExchangeToken
	// Omit both Actor fields or supply both. An actor is a credential, not
	// evidence of delegation. Only the authorization server decides that.
	Actor         ExchangeToken
	Audience      string
	Resource      string
	Scopes        []string
	RequestedType ExchangeTokenType
}

type ExchangeUsage uint8

const (
	ExchangeBearer ExchangeUsage = iota + 1
	// ExchangeOpaqueArtifact is not authorized for use as an HTTP bearer.
	ExchangeOpaqueArtifact
)

// ExchangeResult reports one server response, not an authorization decision.
// Audience and resource describe the request, not claims verified on the token.
type ExchangeResult struct {
	Token      Secret
	IssuedType ExchangeTokenType
	Usage      ExchangeUsage
	Audience   string
	Resource   string
	Scopes     ScopeField
	ExpiresAt  time.Time
}

type Exchanger interface {
	Exchange(context.Context, ExchangeRequest) (ExchangeResult, error)
}

// ExchangePolicy opts a confidential OAuth client into a single configured
// target and explicit scope ceiling. A wider set of targets requires separate
// compositions. Token types match exactly. Leave ActorType empty to forbid it.
type ExchangePolicy struct {
	Audience      string
	Resource      string
	Scopes        []string
	SubjectType   ExchangeTokenType
	ActorType     ExchangeTokenType
	RequestedType ExchangeTokenType
}

// ExchangeClient has no grant store and never creates renewal authority.
type ExchangeClient struct {
	ops    *Operations
	policy ExchangePolicy
}

var _ Exchanger = (*ExchangeClient)(nil)

func supportedExchangeType(t ExchangeTokenType) bool {
	return t == ExchangeAccessToken || t == ExchangeJWT
}

// NewExchangeClient explicitly selects a profile whose server supports RFC 8693.
// It does no discovery or network I/O. Nil policy means the capability is off.
func NewExchangeClient(ops *Operations, policy *ExchangePolicy) (*ExchangeClient, error) {
	if policy == nil || (ops != nil && ops.cfg.auth.Method != ClientSecretBasic) {
		return nil, NewFailure(UnsupportedCapability, NotDispatched)
	}
	if ops == nil || ops.wire == nil || (policy.Audience == "" && policy.Resource == "") ||
		(policy.Audience != "" && !identifier(policy.Audience)) || len(policy.Scopes) == 0 ||
		!supportedExchangeType(policy.SubjectType) || !supportedExchangeType(policy.RequestedType) ||
		(policy.ActorType != "" && !supportedExchangeType(policy.ActorType)) {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	if err := ops.cfg.selection(policy.Scopes, policy.Resource); err != nil {
		return nil, err
	}
	p := *policy
	p.Scopes = slices.Clone(p.Scopes)
	return &ExchangeClient{ops, p}, nil
}

func (e *ExchangeClient) Exchange(ctx context.Context, r ExchangeRequest) (ExchangeResult, error) {
	return e.exchange(ctx, r, nil)
}

// capture is an internal, explicitly selected custody boundary. It receives
// no access token and is called only after validation of the exchange reply.
func (e *ExchangeClient) exchange(ctx context.Context, r ExchangeRequest, capture func(context.Context, string, []string) error) (ExchangeResult, error) {
	if e == nil || e.ops == nil {
		return ExchangeResult{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	o, p := e.ops, e.policy
	if err := o.ready(ctx); err != nil {
		return ExchangeResult{}, err
	}
	if r.Subject.Type != p.SubjectType || r.RequestedType != p.RequestedType {
		return ExchangeResult{}, NewFailure(UnsupportedCapability, NotDispatched)
	}
	actor := !r.Actor.Value.Empty() || r.Actor.Type != ""
	if actor && (r.Actor.Type == "" || r.Actor.Type != p.ActorType || !validExchangeCredential(r.Actor.Value.Reveal())) ||
		!validExchangeCredential(r.Subject.Value.Reveal()) || len(r.Scopes) == 0 || !validSet(r.Scopes, validScope) {
		return ExchangeResult{}, NewFailure(InvalidGrant, NotDispatched)
	}
	if r.Audience != p.Audience || r.Resource != p.Resource || !subsetScopes(r.Scopes, p.Scopes) {
		return ExchangeResult{}, NewFailure(TrustPolicyViolation, NotDispatched)
	}
	requestScopes := slices.Clone(r.Scopes)
	f := url.Values{
		"grant_type":           {exchangeGrant},
		"subject_token":        {r.Subject.Value.Reveal()},
		"subject_token_type":   {string(r.Subject.Type)},
		"requested_token_type": {string(r.RequestedType)},
	}
	if actor {
		f.Set("actor_token", r.Actor.Value.Reveal())
		f.Set("actor_token_type", string(r.Actor.Type))
	}
	if r.Audience != "" {
		f.Set("audience", r.Audience)
	}
	setResource(f, r.Resource)
	setScope(f, requestScopes)
	ctx, cancel := context.WithTimeout(ctx, o.cfg.timeout)
	defer cancel()
	res, started, err := o.post(ctx, TokenEndpoint, f)
	if err != nil {
		return ExchangeResult{}, err
	}
	body, err := readOAuthBody(res, o.limit)
	if err != nil {
		return ExchangeResult{}, err
	}
	defer clear(body)
	if err := ctx.Err(); err != nil {
		return ExchangeResult{}, wireFailure(err, AmbiguousOutcome)
	}
	if res.StatusCode != http.StatusOK {
		return ExchangeResult{}, classifyProviderFailure(res, body, false, o.cfg.auth.Method, true)
	}
	if !jsonMedia(res) {
		return ExchangeResult{}, invalidResponse()
	}
	fields, ok := readResponseFields(body, true)
	defer clear(fields["refresh_token"])
	if !ok || (fields["refresh_token"] != nil) != (capture != nil) {
		return ExchangeResult{}, invalidResponse()
	}
	out, err := parseExchangeResult(fields, r.RequestedType, requestScopes, started, o.ttl)
	if err != nil {
		return ExchangeResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return ExchangeResult{}, wireFailure(err, AmbiguousOutcome)
	}
	if !out.ExpiresAt.IsZero() && !o.now().Before(out.ExpiresAt) {
		return ExchangeResult{}, invalidResponse()
	}
	if capture != nil {
		refresh, ok := stringField(fields["refresh_token"])
		if !ok || !validExchangeCredential(refresh) {
			return ExchangeResult{}, invalidResponse()
		}
		if err := capture(ctx, refresh, requestScopes); err != nil {
			return ExchangeResult{}, err
		}
		if err := ctx.Err(); err != nil {
			return ExchangeResult{}, wireFailure(err, AmbiguousOutcome)
		}
		if !out.ExpiresAt.IsZero() && !o.now().Before(out.ExpiresAt) {
			return ExchangeResult{}, invalidResponse()
		}
	}
	out.Audience, out.Resource = r.Audience, r.Resource
	return out, nil
}

func validExchangeCredential(s string) bool {
	return len(s) <= maxResponseBytes && validWireCredential(s) && !strings.ContainsRune(s, ' ')
}

func parseExchangeResult(f map[string]json.RawMessage, requested ExchangeTokenType, budget []string, started time.Time, ttl time.Duration) (ExchangeResult, error) {
	if f["error"] != nil || f["error_uri"] != nil || f["error_description"] != nil || f["id_token"] != nil {
		return ExchangeResult{}, invalidResponse()
	}
	issued, iOK := stringField(f["issued_token_type"])
	kind, kOK := stringField(f["token_type"])
	token, tOK := stringField(f["access_token"])
	if !iOK || ExchangeTokenType(issued) != requested || !kOK || !tOK {
		return ExchangeResult{}, invalidResponse()
	}
	r := ExchangeResult{IssuedType: requested}
	switch {
	case requested == ExchangeAccessToken && strings.EqualFold(kind, "Bearer") && bearerValue(token):
		r.Usage = ExchangeBearer
	case requested == ExchangeJWT && strings.EqualFold(kind, "N_A") && validExchangeCredential(token):
		r.Usage = ExchangeOpaqueArtifact
	default:
		return ExchangeResult{}, invalidResponse()
	}
	if raw := f["scope"]; raw != nil {
		s, ok := stringField(raw)
		values := strings.Split(s, " ")
		if !ok || !validSet(values, validScope) || !subsetScopes(values, budget) {
			return ExchangeResult{}, NewFailure(TrustPolicyViolation, AmbiguousOutcome)
		}
		r.Scopes = ScopeField{Present: true, Values: values}
	}
	expires, ok := parseExpiry(f["expires_in"], started, ttl)
	if !ok {
		return ExchangeResult{}, invalidResponse()
	}
	r.ExpiresAt, r.Token = expires, NewSecret(token)
	return r, nil
}
