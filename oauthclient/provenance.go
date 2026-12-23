package oauthclient

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// GrantKey must be obtained from an authenticated, authorized application
// context, never trusted directly from request fields. IDs are exact and
// case-sensitive. Use a new GrantID for each independent authorization.
type GrantKey struct {
	Tenant, Namespace, Principal, GrantID string
}

func (k GrantKey) valid() bool {
	return identifier(k.Tenant) && identifier(k.Namespace) && identifier(k.Principal) && identifier(k.GrantID)
}

var (
	ErrGrantContext       = errors.New("invalid grant context")
	ErrGrantProvenance    = errors.New("grant provenance not established")
	ErrCustodyUnavailable = errors.New("grant custody unavailable")
)

// KeyProtector is a trusted, deployment-injected envelope protection port.
// Protect authenticates every byte of context and encrypts material. Open must
// authenticate both before returning plaintext. Key references, algorithm and
// version are the protector's opaque envelope responsibility; old keys may
// open old versions under policy, and Protect must use the current write key.
// No adapter is supplied. Implementations must not retain input buffers, log
// data or return aliased output; return ErrCustodyUnavailable for key-service
// failure. Any other Open error is treated as unauthenticated input.
type KeyProtector interface {
	Protect(ctx context.Context, associatedData, material []byte) ([]byte, error)
	Open(ctx context.Context, associatedData, envelope []byte) ([]byte, error)
}

// BoundGrantCodec is an opt-in bridge with a fixed Operations instance and
// trusted protector. configID and policyID must identify immutable, trusted
// deployment revisions, including CA/egress/credential resolution policy;
// neither may be supplied by an untrusted caller.
type BoundGrantCodec struct{ *codecState }

type codecState struct {
	ops                *Operations
	protector          KeyProtector
	configID, policyID string
	fingerprint        [32]byte
}

func NewBoundGrantCodec(ops *Operations, configID, policyID string, protector KeyProtector) (*BoundGrantCodec, error) {
	if ops == nil || ops.cfg.binding == nil || ops.wire == nil || protector == nil ||
		!identifier(configID) || !identifier(policyID) || ops.cfg.profile.issuer == "" || !ops.cfg.auth.Method.confidentialRefresh() ||
		!ops.cfg.profile.SupportsGrant(AuthorizationCode) || !ops.cfg.profile.SupportsGrant(RefreshToken) {
		return nil, ErrGrantContext
	}
	// Compare durable semantics, not pointer identities. TLS trust and
	// resolver deployment revisions are covered by the explicit policy ID.
	// Keep the historical Auth array and serialization unchanged. The JWT
	// method is distinct by Method and its exclusive policy; rotating its
	// deployed kid under the same logical reference does not rebind a grant.
	c, p := ops.cfg, ops.cfg.profile
	b, err := json.Marshal(struct {
		Profile, Issuer, Client, CredentialRef string
		Protocol                               Protocol
		Method                                 AuthMethod
		Endpoints                              [5]string
		Grants                                 [4]bool
		Auth                                   [3]bool
		Scopes, Resources, Redirects           []string
		Timeout, TTL                           time.Duration
		Limit                                  int64
	}{p.id, p.issuer, c.identity.ID, c.auth.Credential.ReferenceID(), p.protocol, c.auth.Method,
		p.endpoints, p.grants, p.auth, sorted(p.scopes), sorted(p.resources), sorted(c.identity.RedirectURIs),
		c.timeout, ops.ttl, ops.limit})
	if err != nil {
		return nil, ErrGrantContext
	}
	defer clear(b)
	// Retain a snapshot. The public Operations pointer may be reassigned
	// by its owner, but the codec binds to the configuration it fingerprinted.
	snapshot := *ops
	return &BoundGrantCodec{&codecState{&snapshot, protector, configID, policyID, sha256.Sum256(b)}}, nil
}

func sorted(values []string) []string {
	copy := slices.Clone(values)
	slices.Sort(copy)
	return copy
}

// GrantMetadata is deliberately not proof of authority. ExpiresAt describes
// the observed access token only; zero means unknown, never evergreen.
type GrantMetadata struct {
	Key                                   GrantKey
	Issuer, ClientID, ProfileID, Resource string
	ConfigID, PolicyID                    string
	OriginalAuthority, EffectiveScopes    []string
	ExpiresAt                             time.Time
	Generation                            uint64
}

// BoundGrant is an opaque capability, not a row or a freely constructible DTO.
// There is intentionally no refresh token or GrantedScopes getter.
type BoundGrant struct{ state *boundState }
type boundState struct {
	owner       *codecState
	meta        GrantMetadata
	fingerprint [32]byte
	scopes      GrantedScopes
	refresh     Secret
}

func (g BoundGrant) Metadata() (GrantMetadata, bool) {
	if g.state == nil {
		return GrantMetadata{}, false
	}
	m := g.state.meta
	m.OriginalAuthority = slices.Clone(m.OriginalAuthority)
	m.EffectiveScopes = slices.Clone(m.EffectiveScopes)
	return m, true
}

// Acquire uses the existing validated code exchange once. The access token is
// returned only on success; a response without a refresh token is not a
// lifecycle grant and returns ErrGrantProvenance after dispatch. Do not retry
// code exchange on that result. This method does not persist anything.
func (c *BoundGrantCodec) Acquire(ctx context.Context, key GrantKey, req AcquisitionRequest) (BoundGrant, Secret, error) {
	if !c.ready(ctx, key, req.Resource, 1) || req.Grant != AuthorizationCode {
		return BoundGrant{}, Secret{}, ErrGrantContext
	}
	var grant GrantedScopes
	result, err := c.ops.acquire(ctx, req, &grant)
	if err != nil {
		return BoundGrant{}, Secret{}, err
	}
	if grant.binding == nil || result.RefreshToken.Empty() {
		return BoundGrant{}, Secret{}, ErrGrantProvenance
	}
	return c.bind(key, grant, result.RefreshToken, result.ExpiresAt, 1), result.AccessToken, nil
}

func (c *BoundGrantCodec) bind(k GrantKey, scopes GrantedScopes, rt Secret, expiry time.Time, gen uint64) BoundGrant {
	p := c.ops.cfg.profile
	return BoundGrant{&boundState{
		owner: c.codecState,
		meta: GrantMetadata{Key: k, Issuer: p.issuer, ClientID: c.ops.cfg.identity.ID, ProfileID: p.id,
			Resource: scopes.resource, ConfigID: c.configID, PolicyID: c.policyID, OriginalAuthority: scopes.refreshCeiling,
			EffectiveScopes: scopes.effective, ExpiresAt: expiry, Generation: gen},
		fingerprint: c.fingerprint, scopes: scopes, refresh: rt,
	}}
}

const maxEnvelope = 512 * 1024
const provenanceDomain = "yuyaiq.oauthclient.refresh-grant.v1"

type protectionContext struct {
	Domain         string
	Key            GrantKey
	Config, Policy string
	Fingerprint    [32]byte
	Resource       string
	Generation     uint64
}

type sealedPayload struct {
	Domain              string
	Original, Effective []string
	ExpiresAt           time.Time
	Refresh             string
}

func (c *BoundGrantCodec) ready(ctx context.Context, k GrantKey, resource string, gen uint64) bool {
	return c != nil && c.codecState != nil && c.ops != nil && c.protector != nil && ctx != nil && k.valid() && gen > 0 &&
		c.ops.cfg.selection(nil, resource) == nil
}

func (c *BoundGrantCodec) aad(k GrantKey, resource string, gen uint64) []byte {
	data, _ := json.Marshal(protectionContext{provenanceDomain, k, c.configID, c.policyID, c.fingerprint, resource, gen})
	return data
}

// GrantEnvelope encloses only protected bytes. Construction from a storage row
// conveys no authority. Open must authenticate it against independent context.
type GrantEnvelope struct{ data []byte }

func NewGrantEnvelope(ciphertext []byte) (GrantEnvelope, error) {
	if len(ciphertext) == 0 || len(ciphertext) > maxEnvelope {
		return GrantEnvelope{}, ErrGrantProvenance
	}
	return GrantEnvelope{slices.Clone(ciphertext)}, nil
}

func (e GrantEnvelope) Ciphertext() []byte { return slices.Clone(e.data) }

func (c *BoundGrantCodec) Seal(ctx context.Context, grant BoundGrant) (GrantEnvelope, error) {
	s := grant.state
	if s == nil || !c.ready(ctx, s.meta.Key, s.meta.Resource, s.meta.Generation) || s.owner != c.codecState ||
		s.scopes.binding != c.ops.cfg.binding || s.fingerprint != c.fingerprint ||
		s.meta.ConfigID != c.configID || s.meta.PolicyID != c.policyID {
		return GrantEnvelope{}, ErrGrantProvenance
	}
	plain, err := json.Marshal(sealedPayload{provenanceDomain, s.scopes.refreshCeiling, s.scopes.effective, s.meta.ExpiresAt, s.refresh.Reveal()})
	if err != nil || len(plain) > maxEnvelope {
		return GrantEnvelope{}, ErrGrantProvenance
	}
	defer clear(plain)
	protected, err := c.protector.Protect(ctx, c.aad(s.meta.Key, s.meta.Resource, s.meta.Generation), plain)
	if err != nil {
		return GrantEnvelope{}, ErrCustodyUnavailable
	}
	envelope, err := NewGrantEnvelope(protected)
	if err != nil {
		return GrantEnvelope{}, ErrCustodyUnavailable
	}
	return envelope, nil
}

// Open verifies protected provenance and rebinds authority to the current
// equivalent Config instance. The caller must independently authorize key,
// resource and generation and obtain the current envelope from trusted state;
// an old but authentic envelope is not proof of freshness.
func (c *BoundGrantCodec) Open(ctx context.Context, key GrantKey, resource string, generation uint64, envelope GrantEnvelope) (BoundGrant, error) {
	if !c.ready(ctx, key, resource, generation) {
		return BoundGrant{}, ErrGrantContext
	}
	if len(envelope.data) == 0 {
		return BoundGrant{}, ErrGrantProvenance
	}
	plain, err := c.protector.Open(ctx, c.aad(key, resource, generation), slices.Clone(envelope.data))
	if err != nil {
		if err == ErrCustodyUnavailable {
			return BoundGrant{}, ErrCustodyUnavailable
		}
		return BoundGrant{}, ErrGrantProvenance
	}
	defer clear(plain)
	var p sealedPayload
	cfg := c.ops.cfg
	if len(plain) > maxEnvelope || json.Unmarshal(plain, &p) != nil || p.Domain != provenanceDomain ||
		!validWireCredential(p.Refresh) || len(p.Original) == 0 || len(p.Effective) == 0 ||
		cfg.selection(p.Original, resource) != nil || cfg.selection(p.Effective, resource) != nil ||
		!subsetScopes(p.Effective, p.Original) {
		return BoundGrant{}, ErrGrantProvenance
	}
	return c.bind(key, GrantedScopes{cfg.binding, p.Effective, p.Original, resource}, NewSecret(p.Refresh), p.ExpiresAt, generation), nil
}

func (BoundGrant) Format(s fmt.State, _ rune)      { _, _ = s.Write([]byte("[bound grant]")) }
func (BoundGrant) LogValue() slog.Value            { return slog.StringValue("[bound grant]") }
func (BoundGrant) MarshalJSON() ([]byte, error)    { return []byte("null"), nil }
func (GrantEnvelope) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[protected grant]")) }
func (GrantEnvelope) LogValue() slog.Value         { return slog.StringValue("[protected grant]") }
func (GrantEnvelope) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
func (BoundGrantCodec) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[bound grant codec]")) }
func (BoundGrantCodec) LogValue() slog.Value       { return slog.StringValue("[bound grant codec]") }
