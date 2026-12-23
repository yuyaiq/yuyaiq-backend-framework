package bff

import (
	"context"
	"errors"
)

// ErrContinuityUnaccredited means no protected operation may start.
var ErrContinuityUnaccredited = errors.New("bff: continuity not accredited")

// ContinuityScope identifies a configured writer and the history it serves.
// Writer is a non-secret deployment identifier, not a locator or credential.
type ContinuityScope struct {
	Namespace, Epoch, Writer string
}

// ContinuityOutcome reports the observed result of an operation. An authority
// must not treat an unconfirmed commit as a rollback.
type ContinuityOutcome uint8

const (
	ContinuityNotCommitted ContinuityOutcome = iota
	ContinuityCommitted
	ContinuityResultUncertain
)

// ContinuityGuard protects the exact scope until Finish, including while the
// store resolves commit or rollback. Finish is called once, even on operation
// error. It releases the guard and returns nil only if it can attest continuity
// across the protected interval. A result error must not enable use of outputs.
// Finish must support bounded cleanup independently of request cancellation.
type ContinuityGuard interface {
	Finish(ContinuityOutcome) error
}

// ContinuityAuthority belongs to the deployment, outside BFF and the protected
// storage. Acquire must prevent replacement of the accredited writer/history
// for the guard's duration or coordinate fencing that makes a stale operation
// impossible. An availability probe or an expiring lease alone is insufficient.
// The authority must bind Writer to the actual store connection, prevent epoch
// reuse, and fail closed on uncertain history until independently reconciled.
// If a commit might still complete, replacement requires independent fencing
// or reconciliation; releasing the guard alone is not proof of quiescence.
type ContinuityAuthority interface {
	Acquire(context.Context, ContinuityScope) (ContinuityGuard, error)
}
