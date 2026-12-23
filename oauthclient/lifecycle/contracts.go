package lifecycle

import (
	"context"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

// KeyProtector is the independent authenticated custody port at the bridge.
type KeyProtector = oauth.KeyProtector

// WriteOutcome distinguishes a verified commit, a known non-commit, and
// uncertainty. Zero means unknown, never permission to continue or retry.
type WriteOutcome uint8

const (
	WriteUncertain WriteOutcome = iota
	WriteCommitted
	WriteRejected
)

// Record joins the state and the protected refresh material. Store both in one
// atomic write. Retired records must not carry material. A row does not
// authenticate provenance; the codec must verify it after an authorized read.
type Record struct {
	Grant    Grant
	Envelope oauth.GrantEnvelope
}

// MutationID must uniquely identify the logical write (including registration)
// and not be reused for another command. Reconcile is read-only; it is never a
// retry of an uncertain write or of the external OAuth operation.
type MutationID string

// GrantStore is a trusted adapter boundary, not reachable directly by clients.
// All methods use the exact authorized key; not-found is not Tombstone.
// CAS compares the entire expected Guard and atomically writes state/material.
// Adapters must not implement CAS as read/overwrite or reconcile from stale
// replicas. A caller must withhold outputs while the durable outcome is unknown.
type GrantStore interface {
	Insert(ctx context.Context, key oauth.GrantKey, id MutationID, initial Record) (WriteOutcome, error)
	Load(ctx context.Context, key oauth.GrantKey) (Record, error)
	CompareAndSwap(ctx context.Context, key oauth.GrantKey, id MutationID, expected Guard, next Record) (WriteOutcome, error)
	Reconcile(ctx context.Context, key oauth.GrantKey, id MutationID) (WriteOutcome, error)
}

// Lifecycle is the application-facing opt-in contract, not an implementation.
// Implementers must authorize the caller against key on every call; possession
// of a key is not authorization. Refresh is explicit, and only its owner can
// receive an ephemeral AT after a confirmed local commit. Revoke is optional
// by profile and must invalidate locally first. An acknowledgement proves
// neither global revocation nor logout. No automatic replay on uncertainty.
type Lifecycle interface {
	Register(ctx context.Context, key oauth.GrantKey, proven oauth.BoundGrant) (Grant, error)
	Inspect(ctx context.Context, key oauth.GrantKey) (Grant, error)
	Refresh(ctx context.Context, key oauth.GrantKey, scopes []string) (oauth.Secret, error)
	Invalidate(ctx context.Context, key oauth.GrantKey) error
	Revoke(ctx context.Context, key oauth.GrantKey) error
	Retire(ctx context.Context, key oauth.GrantKey) error
}
