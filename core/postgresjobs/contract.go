// Package postgresjobs implements optional tenant-scoped durable work using pgx.
package postgresjobs

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrInvalid       = errors.New("invalid job or configuration")
	ErrForbidden     = errors.New("job operation forbidden")
	ErrNotFound      = errors.New("job not found")
	ErrConflict      = errors.New("job identity or state conflict")
	ErrCapacity      = errors.New("job durable quota exhausted")
	ErrStale         = errors.New("job lease stale")
	ErrStorage       = errors.New("job storage unavailable")
	ErrCommitUnknown = errors.New("job commit outcome unknown")
	ErrPermanent     = errors.New("permanent job failure")
	ErrAmbiguous     = errors.New("remote job outcome ambiguous")
)

//go:embed migrations/*.sql
var Migrations embed.FS

const (
	MaxPayload            = 16 << 10
	Local            Mode = "local"
	IdempotentRemote Mode = "idempotent"
	UnsafeRemote     Mode = "unsafe"
)

type Mode string

type Definition struct {
	Kind    string
	Version int32
	Mode    Mode
	// Validate must be pure and bounded. Its errors are not exposed.
	Validate func(json.RawMessage) error
	// Local work uses only the supplied tx, completes within its budget and must
	// not perform network I/O. A failed callback rolls back both effect and state.
	Local func(context.Context, pgx.Tx, Job) error
	// Remote work runs without a SQL transaction. IdempotentRemote requires the
	// destination to deduplicate Job.Key() across all attempts and reconciliations.
	Remote func(context.Context, Job) error
}

type Request struct {
	ID, Kind string
	Version  int32
	Payload  json.RawMessage
	// A zero RunAt means immediately. Deadline is mandatory and absolute.
	RunAt, Deadline time.Time
	MaxAttempts     int32
}

type Job struct {
	Request
	Tenant   int64
	Mode     Mode
	Attempts int32
}

func (j Job) Key() string { return fmt.Sprintf("%d:%s", j.Tenant, j.ID) }

type Status struct {
	ID, Kind, State, Reason       string
	Version, Attempts, Recoveries int32
	AvailableAt, Deadline         time.Time
}

func validName(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, c := range s {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
