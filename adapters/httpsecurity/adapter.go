package httpsecurity

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

const maxBearer = 4096
const technicalHeader = "X-Authority-Credential"

type evidenceKey struct{}
type requestEvidence struct {
	value   string
	mu      sync.Mutex
	issuer  *Adapter
	bound   security.Identity
	current *verification
}

type verification struct {
	identity security.Identity // zero until this attempt succeeds
}

// begin invalidates the active proof at assignment. A scope belongs to its
// first authenticator; another instance cannot invalidate or establish it.
func (e *requestEvidence) begin(issuer *Adapter) *verification {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.issuer != nil && e.issuer != issuer {
		return nil
	}
	e.issuer = issuer
	e.current = new(verification)
	return e.current
}

func (e *requestEvidence) finish(ctx context.Context, attempt *verification, id security.Identity) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return err
	}
	if e.current != attempt || (e.bound != (security.Identity{}) && e.bound != id) {
		return security.ErrUnauthenticated
	}
	e.bound = id
	attempt.identity = id // publishes the proof only for the current attempt
	return nil
}

func (e *requestEvidence) proof(issuer *Adapter, id security.Identity) *verification {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.issuer != issuer || e.current == nil || e.current.identity != id {
		return nil
	}
	return e.current
}

// WithBearerEvidence creates a new request scope from evidence explicitly
// supplied by the consumer. Never propagate this context to another request.
func WithBearerEvidence(ctx context.Context, bearer string) (context.Context, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if !validBearer(bearer) {
		return nil, security.ErrUnauthenticated
	}
	return context.WithValue(ctx, evidenceKey{}, &requestEvidence{value: bearer}), nil
}

// FileCredential reads a fresh value from a trusted deployment mount. The
// file contains a single token, with no trailing line break.
func FileCredential(path string) CredentialSource {
	return func(ctx context.Context) (string, error) {
		if err := contextError(ctx); err != nil {
			return "", err
		}
		value, err := secureconfig.ReadSecretFile("authority-credential", path, secureconfig.FileOptions{MaxBytes: maxBearer})
		if err != nil {
			return "", security.ErrUnavailable
		}
		defer clear(value)
		if err := contextError(ctx); err != nil {
			return "", err
		}
		return string(value), nil
	}
}

func (a *Adapter) Authenticate(ctx context.Context) (security.Identity, error) {
	if ctx == nil {
		return security.Identity{}, security.ErrInvalidRequest
	}
	if a.auth == "" {
		return security.Identity{}, security.ErrUnsupportedCapability
	}
	evidence, ok := ctx.Value(evidenceKey{}).(*requestEvidence)
	if !ok {
		return security.Identity{}, security.ErrUnauthenticated
	}
	attempt := evidence.begin(a)
	if attempt == nil {
		return security.Identity{}, security.ErrUnauthenticated
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	response, err := a.exchange(ctx, a.auth, evidence.value, struct{}{})
	if err != nil {
		return security.Identity{}, err
	}
	if response.status == http.StatusUnauthorized {
		if response.empty() {
			return security.Identity{}, security.ErrUnauthenticated
		}
		return security.Identity{}, ErrInvalidResponse
	}
	if response.status != http.StatusOK {
		return security.Identity{}, security.ErrUnavailable
	}
	if !response.json() {
		return security.Identity{}, ErrInvalidResponse
	}
	id, err := response.identity(a.cfg.Authority)
	if err != nil {
		return security.Identity{}, err
	}
	if err := evidence.finish(ctx, attempt, id); err != nil {
		return security.Identity{}, err
	}
	return id, nil
}

func (a *Adapter) AuthorizeOperation(ctx context.Context, id security.Identity, op security.Operation) (security.Decision, error) {
	return a.authorize(ctx, id, op, nil, a.operation, a.cfg.Operation)
}
func (a *Adapter) AuthorizeResource(ctx context.Context, id security.Identity, op security.Operation, r security.Resource) (security.Decision, error) {
	return a.authorize(ctx, id, op, &r, a.resource, a.cfg.Resource)
}

type wireIdentity struct {
	Authority string `json:"authority"`
	Subject   string `json:"subject"`
	Tenant    string `json:"tenant,omitempty"`
	Kind      string `json:"kind,omitempty"`
}
type wireResource struct {
	Type      string `json:"type"`
	Reference string `json:"reference"`
}
type authorizationRequest struct {
	Identity  wireIdentity       `json:"identity"`
	Operation security.Operation `json:"operation"`
	Resource  *wireResource      `json:"resource,omitempty"`
}

func (a *Adapter) authorize(ctx context.Context, id security.Identity, op security.Operation, r *security.Resource, destination string, endpoint AuthorizationEndpoint) (security.Decision, error) {
	if err := contextError(ctx); err != nil {
		return security.Unavailable, err
	}
	if destination == "" {
		return security.Unavailable, security.ErrUnsupportedCapability
	}
	trusted, ok := security.IdentityFromContext(ctx)
	key := id.Subject()
	if !ok || trusted != id || key.Authority != a.cfg.Authority || !identifier(key.Subject) ||
		(id.ExternalTenant() != "" && !identifier(id.ExternalTenant())) {
		return security.Unavailable, security.ErrUnauthenticated
	}
	if !identifier(string(op)) || (r != nil && (!identifier(r.Type) || !identifier(r.Reference))) {
		return security.Unavailable, security.ErrInvalidRequest
	}
	var evidence string
	var stillValid func() bool
	cap := security.OperationAuthorization
	if r != nil {
		cap = security.ResourceAuthorization
	}
	composed := a.composed&cap != 0
	if composed {
		stillValid = func() bool { return security.VerifyDelegation(ctx, a, id, op, r, destination) }
	} else {
		issuer := a
		if endpoint.IdentitySource != nil {
			issuer = endpoint.IdentitySource
		}
		state, ok := ctx.Value(evidenceKey{}).(*requestEvidence)
		if !ok {
			return security.Unavailable, security.ErrUnauthenticated
		}
		proof := state.proof(issuer, id)
		if proof == nil {
			return security.Unavailable, security.ErrUnauthenticated
		}
		stillValid = func() bool { return state.proof(issuer, id) == proof }
		if endpoint.ForwardBearer {
			evidence = state.value
		}
	}
	if !stillValid() {
		return security.Unavailable, security.ErrUnauthenticated
	}
	var kind string
	switch id.Kind() {
	case security.Human:
		kind = "human"
	case security.Workload:
		kind = "workload"
	}
	request := authorizationRequest{Identity: wireIdentity{Authority: key.Authority, Subject: key.Subject, Tenant: id.ExternalTenant(), Kind: kind}, Operation: op}
	if r != nil {
		request.Resource = &wireResource{Type: r.Type, Reference: r.Reference}
	}
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()
	var sendGuard []func() bool
	if composed {
		sendGuard = append(sendGuard, stillValid)
	}
	response, err := a.exchange(ctx, destination, evidence, request, sendGuard...)
	if err != nil {
		return security.Unavailable, err
	}
	decision, err := response.decision(endpoint.Format)
	if ctxErr := contextError(ctx); ctxErr != nil {
		return security.Unavailable, ctxErr
	}
	// This check linearizes local acceptance. It cannot revoke a decision
	// already accepted, nor undo processing by the remote authority.
	if !stillValid() {
		return security.Unavailable, security.ErrUnauthenticated
	}
	return decision, err
}

func (a *Adapter) exchange(ctx context.Context, destination, bearer string, value any, guards ...func() bool) (wireResponse, error) {
	var res wireResponse
	if err := contextError(ctx); err != nil {
		return res, err
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return res, security.ErrInvalidRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, destination, bytes.NewReader(payload))
	if err != nil {
		return res, security.ErrInvalidConfiguration
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if a.credential != nil {
		value, err := a.credential(ctx)
		if ctxErr := contextError(ctx); ctxErr != nil {
			return res, ctxErr
		}
		if err != nil || !validBearer(value) {
			return res, security.ErrUnavailable
		}
		req.Header.Set(technicalHeader, value)
	}
	for _, guard := range guards {
		if !guard() {
			return res, security.ErrUnauthenticated
		}
	}
	response, err := a.client.Do(req)
	if err != nil {
		if ctxErr := contextError(ctx); ctxErr != nil {
			return res, ctxErr
		}
		return res, security.ErrUnavailable
	}
	defer response.Body.Close()
	if len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > int64(a.cfg.MaxResponseBytes) {
		return res, ErrInvalidResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(a.cfg.MaxResponseBytes)+1))
	if ctxErr := contextError(ctx); ctxErr != nil {
		return res, ctxErr
	}
	if err != nil || len(body) > a.cfg.MaxResponseBytes || len(response.Trailer) != 0 {
		return res, ErrInvalidResponse
	}
	return wireResponse{status: response.StatusCode, contentType: response.Header.Values("Content-Type"), body: body}, nil
}

func contextError(ctx context.Context) error {
	if ctx == nil {
		return security.ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func validBearer(s string) bool {
	if len(s) == 0 || len(s) > maxBearer {
		return false
	}
	raw := strings.TrimRight(s, "=")
	if raw == "" {
		return false
	}
	for i := range len(raw) {
		c := raw[i]
		if !alnum(c) && !strings.ContainsRune("-._~+/", rune(c)) {
			return false
		}
	}
	return true
}

func identifier(s string) bool {
	return len(s) > 0 && len(s) <= 512 && utf8.ValidString(s) && s == strings.TrimSpace(s) &&
		!strings.ContainsRune(s, utf8.RuneError) && !strings.ContainsFunc(s, unicode.IsControl)
}
