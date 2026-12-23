// Package audit records application-declared facts, not authorization decisions.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

const Version = 1
const MaxBytes = 4096
const MaxMetadata = 8

var (
	ErrValidation  = errors.New("invalid audit event")
	ErrScope       = errors.New("audit scope not established")
	ErrConflict    = errors.New("audit event identity conflict")
	ErrUnavailable = errors.New("audit store unavailable")
	ErrUncertain   = errors.New("audit durability uncertain")
	ErrNotFound    = errors.New("audit evidence not found")
	ErrIntegrity   = errors.New("audit evidence integrity check failed")
	ErrBusiness    = errors.New("audited business mutation failed")
	token          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}$`)
)

type Outcome string

const (
	Attempt   Outcome = "attempt"
	Completed Outcome = "completed"
	Rejected  Outcome = "rejected"
	Failed    Outcome = "failed"
	Uncertain Outcome = "uncertain"
)

type Mode uint8

const (
	Scoped Mode = iota + 1
	Global
)

// Declaration contains application-owned values only. Never pass payloads,
// secrets or arbitrary request strings; use reviewed pseudonymous IDs.
type Declaration struct {
	ID, Action, ObjectType, ObjectID, Correlation string
	OccurredAt                                    time.Time
	Outcome                                       Outcome
	Metadata                                      map[string]string
}

// Key namespaces idempotency by local tenant and application emitter.
// Tenant zero denotes an explicitly configured non-tenant application.
type Key struct {
	Tenant      int64
	Emitter, ID string
}

type actor struct {
	Kind      string `json:"kind"`
	Authority string `json:"authority,omitempty"`
	ID        string `json:"id,omitempty"`
}
type document struct {
	Version     int               `json:"v"`
	ID          string            `json:"id"`
	Emitter     string            `json:"emitter"`
	Tenant      int64             `json:"tenant"`
	OccurredAt  time.Time         `json:"occurred_at"`
	Actor       actor             `json:"actor"`
	Provenance  string            `json:"provenance"`
	Action      string            `json:"action"`
	ObjectType  string            `json:"object_type"`
	ObjectID    string            `json:"object_id"`
	Outcome     Outcome           `json:"outcome"`
	Correlation string            `json:"correlation,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Event can only be created by a Recorder. Database registration time is
// separate and does not participate in equivalence.
type Event struct {
	key       Key
	outcome   Outcome
	canonical string
}

func (e Event) Key() Key         { return e.key }
func (e Event) Outcome() Outcome { return e.outcome }
func (e Event) Canonical() ([]byte, error) {
	if e.canonical == "" {
		return nil, ErrValidation
	}
	return []byte(e.canonical), nil
}

// Recorder fixes emitter and tenancy at composition time. Metadata is a
// defensive copy of finite, application-owned enum sets, not arbitrary text.
type Recorder struct {
	emitter string
	mode    Mode
	values  map[string]map[string]struct{}
}

func NewRecorder(emitter string, mode Mode, rules map[string][]string) (*Recorder, error) {
	if !token.MatchString(emitter) || (mode != Scoped && mode != Global) || len(rules) > MaxMetadata {
		return nil, ErrValidation
	}
	r := &Recorder{emitter: emitter, mode: mode, values: make(map[string]map[string]struct{}, len(rules))}
	for k, allowed := range rules {
		if !token.MatchString(k) || prohibited(k) || len(allowed) == 0 || len(allowed) > 16 {
			return nil, ErrValidation
		}
		r.values[k] = make(map[string]struct{}, len(allowed))
		for _, value := range allowed {
			if !token.MatchString(value) {
				return nil, ErrValidation
			}
			r.values[k][value] = struct{}{}
		}
	}
	return r, nil
}

func prohibited(k string) bool {
	k = strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "", ":", "").Replace(k))
	for _, p := range []string{"token", "password", "passwd", "secret", "cookie", "authorization", "authcode", "credential", "payload", "connectionstring", "privatekey", "dsn", "requestbody", "responsebody"} {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

func Scope(ctx context.Context, t int64) error {
	if ctx == nil {
		return ErrScope
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	scope, ok := tenant.FromContext(ctx)
	if t == 0 && !ok || t > 0 && ok && scope.TenantID == t {
		return nil
	}
	return ErrScope
}

func (r *Recorder) Key(ctx context.Context, id string) (Key, error) {
	if r == nil || ctx == nil || !token.MatchString(id) {
		return Key{}, ErrValidation
	}
	scope, ok := tenant.FromContext(ctx)
	var t int64
	if r.mode == Scoped && ok {
		t = scope.TenantID
	} else if r.mode != Global || ok {
		return Key{}, ErrScope
	}
	if err := Scope(ctx, t); err != nil {
		return Key{}, err
	}
	return Key{t, r.emitter, id}, nil
}

func (k Key) Validate(ctx context.Context) error {
	if k.Tenant < 0 || !token.MatchString(k.Emitter) || !token.MatchString(k.ID) {
		return ErrValidation
	}
	return Scope(ctx, k.Tenant)
}

// Authenticated uses the existing verified Boundary and, for scoped apps,
// the app's trusted mapping of identity to local tenant. The app must install
// that mapping only after its existing authorization checks.
func (r *Recorder) Authenticated(ctx context.Context, d Declaration) (Event, error) {
	if ctx == nil {
		return Event{}, ErrScope
	}
	if err := ctx.Err(); err != nil {
		return Event{}, err
	}
	id, ok := security.IdentityFromContext(ctx)
	if !ok {
		return Event{}, ErrScope
	}
	key := id.Subject()
	kind := "human"
	switch id.Kind() {
	case security.Human:
	case security.Workload:
		kind = "workload"
	default:
		return Event{}, ErrScope
	}
	if !token.MatchString(key.Subject) || !safeAuthority(key.Authority) || (r != nil && r.mode == Scoped && !verifiedCaller(ctx, key.Subject)) {
		return Event{}, ErrScope
	}
	return r.make(ctx, d, actor{kind, key.Authority, key.Subject}, "authenticated")
}

func safeAuthority(s string) bool {
	if token.MatchString(s) {
		return true
	}
	if len(s) > 192 {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == ""
}

func verifiedCaller(ctx context.Context, subject string) bool {
	s, ok := tenant.FromContext(ctx)
	return ok && s.CallerID == subject
}

// Internal is for trusted local code, never for caller-supplied actor claims.
func (r *Recorder) Internal(ctx context.Context, d Declaration, process string) (Event, error) {
	if ctx == nil || !token.MatchString(process) {
		return Event{}, ErrValidation
	}
	if _, ok := security.IdentityFromContext(ctx); ok {
		return Event{}, ErrScope
	}
	if r != nil && r.mode == Scoped && !verifiedCaller(ctx, process) {
		return Event{}, ErrScope
	}
	return r.make(ctx, d, actor{Kind: "process", ID: process}, "internal")
}

// Unknown permits honest recording when identity is absent, not a path for
// recording verified completion without checking the actor.
func (r *Recorder) Unknown(ctx context.Context, d Declaration) (Event, error) {
	if ctx == nil || (d.Outcome != Attempt && d.Outcome != Rejected) {
		return Event{}, ErrValidation
	}
	if _, ok := security.IdentityFromContext(ctx); ok {
		return Event{}, ErrScope
	}
	return r.make(ctx, d, actor{Kind: "unknown"}, "unverified")
}

func (r *Recorder) make(ctx context.Context, d Declaration, a actor, source string) (Event, error) {
	k, err := r.Key(ctx, d.ID)
	if err != nil {
		return Event{}, err
	}
	if !token.MatchString(d.Action) || !token.MatchString(d.ObjectType) || !token.MatchString(d.ObjectID) ||
		(d.Correlation != "" && !token.MatchString(d.Correlation)) || d.OccurredAt.IsZero() || d.OccurredAt.UTC().Year() < 1 || d.OccurredAt.UTC().Year() > 9999 || len(d.Metadata) > MaxMetadata {
		return Event{}, ErrValidation
	}
	switch d.Outcome {
	case Attempt, Completed, Rejected, Failed, Uncertain:
	default:
		return Event{}, ErrValidation
	}
	for k, v := range d.Metadata {
		if _, ok := r.values[k][v]; !ok {
			return Event{}, ErrValidation
		}
	}
	b, err := json.Marshal(document{Version, k.ID, k.Emitter, k.Tenant, d.OccurredAt.UTC(), a, source, d.Action, d.ObjectType, d.ObjectID, d.Outcome, d.Correlation, d.Metadata})
	if err != nil || len(b) > MaxBytes {
		return Event{}, ErrValidation
	}
	return Event{k, d.Outcome, string(b)}, nil
}

// ValidateEvidence checks that the versioned bytes encode the supplied key,
// bounded structure, and canonical encoding. Confirmation is the adapter's job.
func ValidateEvidence(k Key, b []byte) error {
	if len(b) == 0 || len(b) > MaxBytes {
		return ErrIntegrity
	}
	var d document
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&d) != nil || d.Version != Version || d.ID != k.ID || d.Emitter != k.Emitter || d.Tenant != k.Tenant || len(d.Metadata) > MaxMetadata {
		return ErrIntegrity
	}
	if d.Tenant < 0 || !token.MatchString(d.ID) || !token.MatchString(d.Emitter) ||
		!token.MatchString(d.Action) || !token.MatchString(d.ObjectType) || !token.MatchString(d.ObjectID) ||
		(d.Correlation != "" && !token.MatchString(d.Correlation)) || d.OccurredAt.IsZero() || d.OccurredAt.Location() != time.UTC {
		return ErrIntegrity
	}
	switch d.Outcome {
	case Attempt, Completed, Rejected, Failed, Uncertain:
	default:
		return ErrIntegrity
	}
	switch d.Provenance {
	case "authenticated":
		if (d.Actor.Kind != "human" && d.Actor.Kind != "workload") || !safeAuthority(d.Actor.Authority) || !token.MatchString(d.Actor.ID) {
			return ErrIntegrity
		}
	case "internal":
		if d.Actor.Kind != "process" || d.Actor.Authority != "" || !token.MatchString(d.Actor.ID) {
			return ErrIntegrity
		}
	case "unverified":
		if d.Actor != (actor{Kind: "unknown"}) || (d.Outcome != Attempt && d.Outcome != Rejected) {
			return ErrIntegrity
		}
	default:
		return ErrIntegrity
	}
	for k, v := range d.Metadata {
		if !token.MatchString(k) || !token.MatchString(v) || prohibited(k) {
			return ErrIntegrity
		}
	}
	enc, err := json.Marshal(d)
	if err != nil || !bytes.Equal(enc, b) {
		return ErrIntegrity
	}
	return nil
}
