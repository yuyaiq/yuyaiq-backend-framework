package oauthclient

import (
	"context"
	"fmt"
	"log/slog"
)

type ErrorKind uint8

const (
	InvalidConfiguration ErrorKind = iota + 1
	UnsupportedCapability
	InvalidCredentials
	InvalidGrant
	ProviderUnavailable
	Timeout
	Canceled
	InvalidProviderResponse
	TrustPolicyViolation
	ReauthenticationRequired
	AmbiguousOperation
	InvalidTarget
)

type Outcome uint8

const (
	UnknownOutcome Outcome = iota
	NotDispatched
	ProviderRejected
	AmbiguousOutcome
)

// Failure carries only controlled enums; raw responses and underlying errors
// cannot be attached. An ambiguous outcome is not permission to retry.
type Failure struct {
	kind    ErrorKind
	outcome Outcome
}

// allowedOutcomes is the exhaustive matrix. ProviderRejected means a
// confirmed negative result for the operation, not merely a received HTTP status.
var allowedOutcomes = [...]uint8{
	InvalidConfiguration:     1 << NotDispatched,
	UnsupportedCapability:    1 << NotDispatched,
	InvalidCredentials:       1<<UnknownOutcome | 1<<NotDispatched | 1<<ProviderRejected,
	InvalidGrant:             1<<UnknownOutcome | 1<<NotDispatched | 1<<ProviderRejected,
	ProviderUnavailable:      1<<UnknownOutcome | 1<<NotDispatched | 1<<AmbiguousOutcome,
	Timeout:                  1<<UnknownOutcome | 1<<NotDispatched | 1<<AmbiguousOutcome,
	Canceled:                 1<<UnknownOutcome | 1<<NotDispatched | 1<<AmbiguousOutcome,
	InvalidProviderResponse:  1<<UnknownOutcome | 1<<AmbiguousOutcome,
	TrustPolicyViolation:     1<<UnknownOutcome | 1<<NotDispatched | 1<<AmbiguousOutcome,
	ReauthenticationRequired: 1<<UnknownOutcome | 1<<NotDispatched | 1<<ProviderRejected,
	AmbiguousOperation:       1 << AmbiguousOutcome,
	InvalidTarget:            1 << ProviderRejected,
}

// NewFailure preserves any evidence of a possible remote effect. An
// inconsistent post-dispatch pair becomes ambiguous, never NotDispatched.
// Unknown input cannot prove an operation safe to retry.
func NewFailure(kind ErrorKind, outcome Outcome) Failure {
	if kind == AmbiguousOperation {
		return Failure{kind, AmbiguousOutcome}
	}
	if kind >= InvalidConfiguration && kind <= InvalidTarget && outcome <= AmbiguousOutcome &&
		allowedOutcomes[kind]&(1<<outcome) != 0 {
		return Failure{kind, outcome}
	}
	if outcome == AmbiguousOutcome || outcome == ProviderRejected {
		if kind >= InvalidConfiguration && kind <= InvalidTarget && allowedOutcomes[kind]&(1<<AmbiguousOutcome) != 0 {
			return Failure{kind, AmbiguousOutcome}
		}
		return Failure{AmbiguousOperation, AmbiguousOutcome}
	}
	if kind >= InvalidConfiguration && kind <= InvalidTarget && allowedOutcomes[kind]&(1<<UnknownOutcome) != 0 {
		return Failure{kind, UnknownOutcome}
	}
	return Failure{ProviderUnavailable, UnknownOutcome}
}
func (f Failure) Kind() ErrorKind {
	if f.kind == 0 {
		return ProviderUnavailable
	}
	return f.kind
}
func (f Failure) Outcome() Outcome { return f.outcome }
func (f Failure) Is(target error) bool {
	return (target == context.Canceled && f.Kind() == Canceled) || (target == context.DeadlineExceeded && f.Kind() == Timeout)
}
func (f Failure) LogValue() slog.Value       { return slog.StringValue(f.Error()) }
func (f Failure) GoString() string           { return f.Error() }
func (f Failure) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(f.Error())) }
func (f Failure) Error() string {
	switch f.Kind() {
	case InvalidConfiguration:
		return "oauth client: invalid configuration"
	case UnsupportedCapability:
		return "oauth client: unsupported capability"
	case InvalidCredentials:
		return "oauth client: invalid credentials"
	case InvalidGrant:
		return "oauth client: invalid grant"
	case Timeout:
		return "oauth client: timeout"
	case Canceled:
		return "oauth client: canceled"
	case InvalidProviderResponse:
		return "oauth client: invalid provider response"
	case TrustPolicyViolation:
		return "oauth client: trust policy violation"
	case ReauthenticationRequired:
		return "oauth client: reauthentication required"
	case InvalidTarget:
		return "oauth client: invalid exchange target"
	case AmbiguousOperation:
		return "oauth client: ambiguous operation outcome"
	default:
		return "oauth client: provider unavailable"
	}
}
