package oauthclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const exchangeCustodyDomain = "yuyaiq.oauthclient.exchange-refresh-custody.v1"

// MaxExchangeCustodyRetention limits the lifetime of an in-memory receipt.
// This limit does not describe provider validity or guarantee memory erasure.
const MaxExchangeCustodyRetention = time.Hour

type ExchangeCustodyAction uint8

const (
	ExchangeCustodyAccept ExchangeCustodyAction = iota + 1
	ExchangeCustodyVerify
	ExchangeCustodyDiscard
)

// ExchangeCustodyPolicy is a deployment opt-in for one trusted exchange
// profile that allows an RT in its response. ID identifies the immutable
// deployment policy. Authorize must establish caller and operation authority
// from trusted context, not merely from the supplied key. It must be safe for
// concurrent calls. This decision never authorizes provider operations.
type ExchangeCustodyPolicy struct {
	ID        string
	Retention time.Duration
	Authorize func(context.Context, GrantKey, ExchangeCustodyAction) bool
}

// ExchangeCustodian protects only an RT returned by its configured AS. It has
// neither a renewal port nor durable storage, and never exposes a raw RT.
type ExchangeCustodian struct{ state *exchangeCustodyState }

type exchangeCustodyState struct {
	client    ExchangeClient
	protector KeyProtector
	policy    ExchangeCustodyPolicy
}

// ExchangeCustodyReceipt is a process-local, non-exportable reference, not an
// authority or a renewable grant. Copies share expiry and discard. It can be
// verified or discarded only by the custodian and an authorized caller.
type ExchangeCustodyReceipt struct{ entry *exchangeCustodyEntry }

type exchangeCustodyEntry struct {
	owner  *exchangeCustodyState
	key    GrantKey
	until  time.Time
	aad    []byte
	mu     sync.Mutex
	sealed []byte
	timer  *time.Timer
}

func (ExchangeCustodyReceipt) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[exchange custody]"))
}
func (ExchangeCustodyReceipt) LogValue() slog.Value         { return slog.StringValue("[exchange custody]") }
func (ExchangeCustodyReceipt) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

// NewExchangeCustodian is separate from NewExchangeClient; ordinary Exchange
// continues to reject any refresh_token. The protector must be a trusted
// implementation honoring the KeyProtector ownership and authentication contract.
func NewExchangeCustodian(client *ExchangeClient, protector KeyProtector, policy ExchangeCustodyPolicy) (*ExchangeCustodian, error) {
	if client == nil || client.ops == nil || client.ops.wire == nil || client.ops.cfg.profile.Issuer() == "" ||
		protector == nil || !identifier(policy.ID) || policy.Authorize == nil ||
		policy.Retention <= 0 || policy.Retention > MaxExchangeCustodyRetention {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	ops := *client.ops
	frozen := *client
	frozen.ops = &ops
	return &ExchangeCustodian{&exchangeCustodyState{frozen, protector, policy}}, nil
}

func (c *ExchangeCustodian) permits(ctx context.Context, key GrantKey, action ExchangeCustodyAction) bool {
	return c != nil && c.state != nil && ctx != nil && ctx.Err() == nil && key.valid() &&
		c.state.policy.Authorize(ctx, key, action) && ctx.Err() == nil
}

// ExchangeAndCustody returns the normal exchange result only after the
// separate local receipt was successfully sealed. An omitted RT or a failed
// seal is not an authorization to replay an already-dispatched request.
func (c *ExchangeCustodian) ExchangeAndCustody(ctx context.Context, key GrantKey, req ExchangeRequest) (ExchangeResult, ExchangeCustodyReceipt, error) {
	if !c.permits(ctx, key, ExchangeCustodyAccept) {
		return ExchangeResult{}, ExchangeCustodyReceipt{}, NewFailure(TrustPolicyViolation, NotDispatched)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ExchangeResult{}, ExchangeCustodyReceipt{}, NewFailure(ProviderUnavailable, NotDispatched)
	}
	var entry *exchangeCustodyEntry
	result, err := c.state.client.exchange(ctx, req, func(ctx context.Context, rt string, scopes []string) error {
		if !c.permits(ctx, key, ExchangeCustodyAccept) {
			return NewFailure(TrustPolicyViolation, AmbiguousOutcome)
		}
		until := time.Now().Add(c.state.policy.Retention)
		cfg := c.state.client.ops.cfg
		aad, err := json.Marshal(struct {
			Domain, Policy, Issuer, Profile, Client, Endpoint, Audience, Resource string
			SubjectType, ActorType, RequestedType                                 ExchangeTokenType
			Key                                                                   GrantKey
			Scopes                                                                []string
			Nonce                                                                 [16]byte
			Expires                                                               time.Time
		}{exchangeCustodyDomain, c.state.policy.ID, cfg.profile.Issuer(), cfg.profile.ID(), cfg.identity.ID,
			cfg.profile.endpoints[TokenEndpoint], req.Audience, req.Resource, req.Subject.Type, req.Actor.Type,
			req.RequestedType, key, sorted(scopes), nonce, until.UTC()})
		if err != nil {
			return NewFailure(AmbiguousOperation, AmbiguousOutcome)
		}
		plain := []byte(rt)
		defer clear(plain)
		sealed, err := c.state.protector.Protect(ctx, aad, plain)
		if err != nil || len(sealed) == 0 || len(sealed) > maxEnvelope || !time.Now().Before(until) ||
			!c.permits(ctx, key, ExchangeCustodyAccept) {
			clear(sealed)
			return NewFailure(AmbiguousOperation, AmbiguousOutcome)
		}
		entry = &exchangeCustodyEntry{owner: c.state, key: key, until: until, aad: aad, sealed: sealed}
		entry.mu.Lock()
		entry.timer = time.AfterFunc(time.Until(until), entry.discard)
		entry.mu.Unlock()
		return nil
	})
	if err != nil {
		if entry != nil {
			entry.discard()
		}
		return ExchangeResult{}, ExchangeCustodyReceipt{}, err
	}
	if entry == nil || !entry.available() {
		return ExchangeResult{}, ExchangeCustodyReceipt{}, NewFailure(AmbiguousOperation, AmbiguousOutcome)
	}
	return result, ExchangeCustodyReceipt{entry}, nil
}

// Verify authenticates and immediately discards the opened material inside
// this boundary. Success proves integrity for this receipt, not RT validity,
// freshness at the AS, delegation, or renewal rights.
func (c *ExchangeCustodian) Verify(ctx context.Context, key GrantKey, receipt ExchangeCustodyReceipt) error {
	if !c.permits(ctx, key, ExchangeCustodyVerify) || !c.owns(key, receipt) {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	e := receipt.entry
	e.mu.Lock()
	if len(e.sealed) == 0 || !time.Now().Before(e.until) {
		e.mu.Unlock()
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	sealed := bytes.Clone(e.sealed)
	e.mu.Unlock()
	defer clear(sealed)
	verifyCtx, cancel := context.WithDeadline(ctx, e.until)
	defer cancel()
	plain, err := c.state.protector.Open(verifyCtx, bytes.Clone(e.aad), sealed)
	defer clear(plain)
	if err != nil || len(plain) == 0 || !c.permits(verifyCtx, key, ExchangeCustodyVerify) || !e.available() {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	return nil
}

// Discard is idempotent for a permitted caller and an owned receipt. It
// invalidates all copies and drops the encrypted buffer. No secure erasure of
// every copy made by the Go runtime, transport or key provider is promised.
func (c *ExchangeCustodian) Discard(ctx context.Context, key GrantKey, receipt ExchangeCustodyReceipt) error {
	if !c.permits(ctx, key, ExchangeCustodyDiscard) || !c.owns(key, receipt) {
		return NewFailure(TrustPolicyViolation, NotDispatched)
	}
	receipt.entry.discard()
	return nil
}

func (c *ExchangeCustodian) owns(key GrantKey, r ExchangeCustodyReceipt) bool {
	return r.entry != nil && r.entry.owner == c.state && r.entry.key == key
}

func (e *exchangeCustodyEntry) available() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sealed) != 0 && time.Now().Before(e.until)
}

func (e *exchangeCustodyEntry) discard() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	clear(e.sealed)
	e.sealed = nil
}
