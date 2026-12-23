// Package lifecycle defines opt-in refresh-grant lifecycle contracts. It does
// not run OAuth, store tokens or coordinate processes.
package lifecycle

import (
	"errors"
	"math"
	"slices"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

var (
	ErrUnauthorized = errors.New("grant access not authorized")
	ErrProvenance   = oauth.ErrGrantProvenance
	ErrCustody      = oauth.ErrCustodyUnavailable
	ErrConflict     = errors.New("grant version or attempt conflict")
	ErrInvalidState = errors.New("invalid grant state transition")
	ErrUncertain    = errors.New("grant operation outcome uncertain")
	ErrReauthorize  = errors.New("grant requires reauthorization")
	ErrNotFound     = errors.New("grant not found")
)

type State uint8

const (
	Active State = iota + 1
	Prepared
	DispatchArmed
	Quarantined
	ReauthorizationRequired
	Disabled
	RevocationAcknowledged
	Tombstone
)

type Event uint8

const (
	Prepare Event = iota + 1
	CancelPrepared
	ArmDispatch
	ConfirmedNotDispatched
	ConfirmedRefresh
	TerminalRejection
	UncertainDispatch
	Invalidate
	AcknowledgeRevocation
	Retire
)

// Guard compares version, generation, fence, and attempt together. Attempt
// IDs are assigned by the trusted coordinator, unique per reservation. Fence
// is local to one grant and does not fence a remote OAuth request.
type Guard struct {
	Version, Generation, Fence uint64
	Attempt                    string
}

type Change struct {
	Expected Guard
	Event    Event
	// Attempt is set only for Prepare. For all other events Expected identifies
	// the attempt, if any. A successor is supplied only with confirmed refresh.
	Attempt string
	// Successor identifies a validated refresh result, not an arbitrary scope DTO.
	// 05E-03A can model all transitions, but minting a successor is deferred.
	Successor oauth.BoundGrant
}

// Grant contains metadata only. It cannot authorize access to a row or mint
// authority. Store implementations must treat identity as immutable.
type Grant struct {
	meta          oauth.GrantMetadata
	guard         Guard
	state         State
	retainUntil   time.Time
	indeterminate bool
}

func Register(grant oauth.BoundGrant, retainUntil time.Time) (Grant, error) {
	meta, ok := grant.Metadata()
	if !ok || meta.Generation != 1 {
		return Grant{}, ErrProvenance
	}
	return Grant{meta: meta, guard: Guard{Version: 1, Generation: 1, Fence: 1}, state: Active, retainUntil: retainUntil}, nil
}

func (g Grant) State() State           { return g.state }
func (g Grant) Guard() Guard           { return g.guard }
func (g Grant) RetainUntil() time.Time { return g.retainUntil }

// Checkpoint carries storage metadata only. It is not authenticated by the
// provenance codec; the store is responsible for state integrity, freshness,
// authorization and non-rollback. Never accept it directly from a client.
type Checkpoint struct {
	State       State
	Guard       Guard
	RetainUntil time.Time
	// Indeterminate survives invalidation so disabling an uncertain grant
	// cannot turn it into a candidate for credential reuse.
	Indeterminate bool
}

func (g Grant) Checkpoint() Checkpoint {
	return Checkpoint{g.state, g.guard, g.retainUntil, g.indeterminate}
}

func (g Grant) Metadata() oauth.GrantMetadata {
	m := g.meta
	m.OriginalAuthority = slices.Clone(m.OriginalAuthority)
	m.EffectiveScopes = slices.Clone(m.EffectiveScopes)
	return m
}

// Restore rebuilds the domain model after an authoritative store read. An
// eligible grant also requires an already authenticated envelope opened by the
// deployment's trusted codec for the independently authorized key and current
// generation. This function does not attest to the truth of the checkpoint.
func Restore(key oauth.GrantKey, cp Checkpoint, proven oauth.BoundGrant) (Grant, error) {
	g := cp.Guard
	if cp.State < Active || cp.State > Tombstone || g.Version == 0 || g.Generation == 0 || g.Fence == 0 ||
		g.Generation > g.Version || g.Fence > g.Version || key.Tenant == "" || key.Namespace == "" ||
		key.Principal == "" || key.GrantID == "" {
		return Grant{}, ErrInvalidState
	}
	if (cp.State == Quarantined && !cp.Indeterminate) ||
		(cp.Indeterminate && cp.State != Quarantined && cp.State != Disabled && cp.State != Tombstone) {
		return Grant{}, ErrInvalidState
	}
	withAttempt := cp.State == Prepared || cp.State == DispatchArmed || cp.State == Quarantined
	if withAttempt && !validAttempt(g.Attempt) || !withAttempt && g.Attempt != "" {
		return Grant{}, ErrInvalidState
	}
	meta, present := proven.Metadata()
	needsProvenance := cp.State == Active || cp.State == Prepared || cp.State == DispatchArmed
	if needsProvenance && !present || present && (cp.State == Tombstone || meta.Key != key || meta.Generation != g.Generation) {
		return Grant{}, ErrProvenance
	}
	if !present {
		meta.Key = key
	}
	return Grant{meta: meta, guard: g, state: cp.State, retainUntil: cp.RetainUntil, indeterminate: cp.Indeterminate}, nil
}

func validAttempt(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Advance evaluates intent against a snapshot; it does not persist, prove a
// remote result or permit dispatch. Confirmed events require evidence supplied
// by a trusted coordinator. Only a confirmed durable ArmDispatch authorizes
// that owner to dispatch once. A matching version alone is not authority.
func (g Grant) Advance(ch Change, now time.Time) (Grant, error) {
	meta, hasSuccessor := ch.Successor.Metadata()
	return g.advance(ch, now, meta, hasSuccessor)
}

func (g Grant) advance(ch Change, now time.Time, meta oauth.GrantMetadata, hasSuccessor bool) (Grant, error) {
	if g.state == 0 || g.state == Tombstone || g.guard.Version == math.MaxUint64 {
		return Grant{}, ErrInvalidState
	}
	if ch.Expected != g.guard {
		return Grant{}, ErrConflict
	}
	if (ch.Event != Prepare && ch.Attempt != "") || (ch.Event != ConfirmedRefresh && hasSuccessor) {
		return Grant{}, ErrInvalidState
	}
	next := g
	next.guard.Version++
	var release bool
	switch {
	case g.state == Active && ch.Event == Prepare && validAttempt(ch.Attempt):
		next.state, next.guard.Attempt = Prepared, ch.Attempt
		if next.guard.Fence == math.MaxUint64 {
			return Grant{}, ErrInvalidState
		}
		next.guard.Fence++
	case g.state == Prepared && ch.Event == CancelPrepared:
		next.state, release = Active, true
	case g.state == Prepared && ch.Event == ArmDispatch:
		next.state = DispatchArmed
	case g.state == DispatchArmed && ch.Event == ConfirmedNotDispatched:
		next.state, release = Active, true
	case g.state == DispatchArmed && ch.Event == ConfirmedRefresh:
		if !hasSuccessor || g.guard.Generation == math.MaxUint64 ||
			meta.Generation != g.guard.Generation+1 || !sameAuthority(g.meta, meta) ||
			(!meta.ExpiresAt.IsZero() && (now.IsZero() || !now.Before(meta.ExpiresAt))) {
			return Grant{}, ErrProvenance
		}
		next.meta, next.guard.Generation = meta, meta.Generation
		next.state, release = Active, true
	case g.state == DispatchArmed && ch.Event == TerminalRejection:
		next.state, release = ReauthorizationRequired, true
	case g.state == DispatchArmed && ch.Event == UncertainDispatch:
		// Keep attempt and fence for local reconciliation. No transition out
		// of quarantine may resume refresh or dispatch for this grant.
		next.state, next.indeterminate = Quarantined, true
	case (g.state == Active || g.state == Prepared || g.state == DispatchArmed ||
		g.state == Quarantined || g.state == ReauthorizationRequired) && ch.Event == Invalidate:
		next.state, release = Disabled, true
		next.indeterminate = g.indeterminate || g.state == DispatchArmed
	case g.state == Disabled && !g.indeterminate && ch.Event == AcknowledgeRevocation:
		next.state = RevocationAcknowledged
	case (g.state == Disabled || g.state == RevocationAcknowledged || g.state == Quarantined ||
		g.state == ReauthorizationRequired) && ch.Event == Retire:
		if now.IsZero() || g.retainUntil.IsZero() || now.Before(g.retainUntil) {
			return Grant{}, ErrInvalidState
		}
		next.state, release = Tombstone, true
		next.meta = oauth.GrantMetadata{Key: g.meta.Key}
	default:
		return Grant{}, ErrInvalidState
	}
	if release {
		if next.guard.Fence == math.MaxUint64 {
			return Grant{}, ErrInvalidState
		}
		next.guard.Attempt = ""
		next.guard.Fence++
	}
	return next, nil
}

func sameAuthority(a, b oauth.GrantMetadata) bool {
	if a.Key != b.Key || a.Issuer != b.Issuer || a.ClientID != b.ClientID || a.ProfileID != b.ProfileID ||
		a.Resource != b.Resource || a.ConfigID != b.ConfigID || a.PolicyID != b.PolicyID ||
		!slices.Equal(sortedAuthority(a.OriginalAuthority), sortedAuthority(b.OriginalAuthority)) {
		return false
	}

	return true
}

func sortedAuthority(values []string) []string {
	copy := slices.Clone(values)
	slices.Sort(copy)
	return copy
}
