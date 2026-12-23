package bff

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

// ErrWriteUncertain means the store could not confirm the commit or the
// continuity needed to disclose its result. A handler
// must not issue a session cookie or retry the mutation based on this error.
var ErrWriteUncertain = errors.New("bff: session write outcome uncertain")

// EnterpriseStore is selected explicitly. The old Store remains sufficient
// for one instance. Implementations must serialize execution against the
// current session. Admit is the final local decision and must be ordered with
// invalidation and rotation. Admit must return an error unless the decision
// and applicable continuity are confirmed. It does not dispatch remote HTTP
// and invalidation never retroactively cancels an already admitted request.
type EnterpriseStore interface {
	Store
	BeginSealed(context.Context, string, string, []byte, time.Time) error
	TakeSealed(context.Context, string, string) ([]byte, error)
	Admit(context.Context, string, string) error
	Change(context.Context, string, string, string, Session) error
	Maintain(context.Context, string, func(context.Context, Session) (Session, error)) error
}

// ContextIdentity carries no credentials. The application's authority must
// verify the proposed context and provision a fresh compatible access token.
// BFF does not evaluate roles or translate grants between contexts.
type ContextIdentity struct {
	Issuer, Subject string
	Scope           tenant.Scope
}

type ContextAuthorization struct {
	Scope       tenant.Scope
	AccessToken oauthclient.Secret
	ExpiresAt   time.Time
}

type EnterpriseOptions struct {
	Store                EnterpriseStore
	TransactionProtector oauthclient.KeyProtector
	// ProfileVersion must match across replicas, and change whenever the
	// trusted provider/client configuration changes.
	ProfileVersion string
	// AuthorizeContext is optional. The intent is an untrusted selector,
	// never an authorization assertion. Return a freshly validated credential.
	AuthorizeContext func(context.Context, ContextIdentity, string) (ContextAuthorization, error)
}

// NewEnterprise composes the same BFF with a shared store and a dedicated,
// explicitly configured transaction protector. The caller must select
// independent keys/domains for transaction and access-token protection.
func NewEnterprise(c Config, e EnterpriseOptions) (*Handler, error) {
	if e.Store == nil || e.TransactionProtector == nil || !validName(e.ProfileVersion) || c.Store != nil {
		return nil, ErrConfig
	}
	c.Store = e.Store
	h, err := New(c)
	if err == nil {
		h.enterprise = &e
	}
	return h, err
}

type sealedTransaction struct {
	Provider, ReturnTo, Previous, Nonce, Verifier string
	Until                                         time.Time
	Target                                        [32]byte
}

func (h *Handler) transactionAAD(state, proof string) []byte {
	v, _ := json.Marshal([]string{"yuyaiq.bff.login.v1", h.c.PublicOrigin, h.enterprise.ProfileVersion, state, proof})
	return v
}

func (h *Handler) beginPortable(ctx context.Context, state, proof, target string, t Transaction) error {
	data, err := json.Marshal(sealedTransaction{t.Provider, t.ReturnTo, t.Previous.Reveal(), t.Nonce.Reveal(), t.Verifier.Reveal(), t.Until, sha256.Sum256([]byte(target))})
	if err != nil {
		return ErrStore
	}
	defer clear(data)
	sealed, err := h.enterprise.TransactionProtector.Protect(ctx, h.transactionAAD(state, proof), data)
	if err != nil || len(sealed) == 0 || len(sealed) > 512<<10 {
		return ErrStore
	}
	return h.enterprise.Store.BeginSealed(ctx, state, proof, sealed, t.Until)
}

func (h *Handler) takePortable(ctx context.Context, state, proof string) (Transaction, error) {
	if !validHandle(state) || !validHandle(proof) {
		return Transaction{}, ErrStore
	}
	sealed, err := h.enterprise.Store.TakeSealed(ctx, state, proof)
	if err != nil {
		return Transaction{}, err
	}
	data, err := h.enterprise.TransactionProtector.Open(ctx, h.transactionAAD(state, proof), sealed)
	defer clear(data)
	var dto sealedTransaction
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &dto) != nil || !h.now().Before(dto.Until) ||
		!validHandle(dto.Verifier) || !validHandle(dto.Nonce) || !safeRoute(dto.ReturnTo) {
		return Transaction{}, ErrStore
	}
	p, ok := h.c.Providers[dto.Provider]
	if !ok {
		return Transaction{}, ErrStore
	}
	challenge := sha256.Sum256([]byte(dto.Verifier))
	target, binding, err := p.RP.AuthorizationURL(h.c.PublicOrigin+"/callback", p.Scopes, p.Resource, state, dto.Nonce, base64.RawURLEncoding.EncodeToString(challenge[:]))
	if err != nil || sha256.Sum256([]byte(target)) != dto.Target {
		return Transaction{}, ErrStore
	}
	return Transaction{Provider: dto.Provider, ReturnTo: dto.ReturnTo, Previous: oauthclient.NewSecret(dto.Previous), Nonce: oauthclient.NewSecret(dto.Nonce), Verifier: oauthclient.NewSecret(dto.Verifier), Binding: binding, Until: dto.Until}, nil
}

func validHandle(s string) bool {
	if len(s) != 43 {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil
}

func (h *Handler) contextChange(w http.ResponseWriter, r *http.Request) {
	if h.enterprise == nil || h.enterprise.AuthorizeContext == nil {
		w.WriteHeader(404)
		return
	}
	orig, csrf, intent := r.Header.Values("Origin"), r.Header.Values("X-CSRF-Token"), r.Header.Values("X-BFF-Context")
	if len(orig) != 1 || orig[0] != h.c.PublicOrigin || len(csrf) != 1 || !validHandle(csrf[0]) || len(intent) != 1 || !validName(intent[0]) || r.ContentLength != 0 || r.URL.RawQuery != "" {
		w.WriteHeader(403)
		return
	}
	sid := cookie(r, sessionCookie)
	s, _, err := h.enterprise.Store.Use(r.Context(), sid, "", h.now(), h.c.Idle, 0)
	if err != nil || !equal(s.CSRF.Reveal(), csrf[0]) {
		w.WriteHeader(403)
		return
	}
	prior := s.Scope
	identity := ContextIdentity{s.Issuer, s.Subject, prior}
	current := tenant.WithTrustedScope(r.Context(), prior)
	grant, err := h.enterprise.AuthorizeContext(current, identity, intent[0])
	if err != nil || grant.Scope.TenantID <= 0 || prior.CallerID != grant.Scope.CallerID || grant.AccessToken.Empty() || !h.now().Before(grant.ExpiresAt) {
		w.WriteHeader(403)
		return
	}
	priorToken, err := h.c.Protector.Open(current, aad(s, h.c.PublicOrigin, h.c.UpstreamURL), s.SealedAccess)
	defer clear(priorToken)
	freshToken := []byte(grant.AccessToken.Reveal())
	defer clear(freshToken)
	if err != nil || len(priorToken) == 0 || subtle.ConstantTimeCompare(priorToken, freshToken) == 1 {
		w.WriteHeader(403)
		return
	}
	next := random()
	s.CSRF = oauthclient.NewSecret(random())
	if next == "" || s.CSRF.Empty() {
		w.WriteHeader(503)
		return
	}
	s.Scope, s.AccessExpiry, s.Rotated = grant.Scope, grant.ExpiresAt, h.now()
	s.SealedAccess, err = h.c.Protector.Protect(tenant.WithTrustedScope(r.Context(), s.Scope), aad(s, h.c.PublicOrigin, h.c.UpstreamURL), freshToken)
	if err != nil || len(s.SealedAccess) == 0 || len(s.SealedAccess) > 512<<10 || h.enterprise.Store.Change(r.Context(), sid, next, csrf[0], s) != nil {
		w.WriteHeader(503)
		return
	}
	set(w, sessionCookie, next, http.SameSiteStrictMode, s.Absolute)
	h.record(r.Context(), s, "session.context")
	w.WriteHeader(204)
}

// RewrapAccess replaces ciphertext only after a successful store-side
// generation check. It does not extend expiry or restore missing sessions.
func (h *Handler) RewrapAccess(ctx context.Context, logicalID string, p interface {
	Rewrap(context.Context, []byte, []byte) ([]byte, error)
}) error {
	if h.enterprise == nil || p == nil {
		return ErrConfig
	}
	return h.enterprise.Store.Maintain(ctx, logicalID, func(ctx context.Context, s Session) (Session, error) {
		out, err := p.Rewrap(tenant.WithTrustedScope(ctx, s.Scope), aad(s, h.c.PublicOrigin, h.c.UpstreamURL), s.SealedAccess)
		if err != nil || len(out) == 0 || len(out) > 512<<10 {
			return Session{}, ErrStore
		}
		s.SealedAccess = out
		return s, nil
	})
}
