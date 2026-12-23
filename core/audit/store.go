package audit

import (
	"context"
	"errors"
	"time"
)

type Disposition string

const (
	Confirmed  Disposition = "confirmed"
	Equivalent Disposition = "equivalent"
)

// Receipt is only returned after the enclosing commit is confirmed, or a
// committed equivalent is observed. No receipt is meaningful on error.
type Receipt struct {
	Disposition Disposition
	RecordedAt  time.Time
}
type Evidence struct {
	Receipt   Receipt
	Canonical []byte
}

// Store is synchronous and durable. Its errors distinguish validation,
// scope, conflict, cancellation, unavailability and uncertain commit.
type Store interface {
	Append(context.Context, Event) (Receipt, error)
}

type Reader interface {
	Read(context.Context, Key) (Evidence, error)
}

// Informational always returns the write result; a mandatory observer must
// handle sanitized failures explicitly. No fallback storage is implied.
func Informational(ctx context.Context, s Store, e Event, onFailure func(error)) (Receipt, error) {
	if s == nil || onFailure == nil {
		return Receipt{}, ErrValidation
	}
	rec, err := s.Append(ctx, e)
	if err != nil {
		// Do not forward even a custom provider's raw error into logs.
		err = safe(err)
		onFailure(err)
		return Receipt{}, err
	}
	if rec.RecordedAt.IsZero() || (rec.Disposition != Confirmed && rec.Disposition != Equivalent) {
		onFailure(ErrUncertain)
		return Receipt{}, ErrUncertain
	}
	return rec, nil
}

func safe(err error) error {
	for _, kind := range []error{ErrUncertain, ErrIntegrity, ErrConflict, ErrScope, ErrValidation, context.DeadlineExceeded, context.Canceled, ErrUnavailable} {
		if errors.Is(err, kind) {
			return kind
		}
	}
	return ErrUnavailable
}
