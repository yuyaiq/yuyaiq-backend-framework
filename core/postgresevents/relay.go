package postgresevents

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/events"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
)

// Publish must return nil only after a confirmation under the configured
// durability profile. Ambiguous failures are never marked published.
type Publish func(ctx context.Context, wire []byte) error

type Outcome string

const (
	Published Outcome = "published"
	Ambiguous Outcome = "ambiguous"
	Retry     Outcome = "retry"
	Parked    Outcome = "terminal"
)

type Observation struct {
	Outcome  Outcome
	Duration time.Duration
}

type Relay struct {
	Pool    *pgxpool.Pool
	Publish Publish
	// Observe is optional, synchronous and must be bounded. No identifiers are exposed.
	Observe                                                              func(Observation)
	Poll, DatabaseTimeout, PublishTimeout, Lease, MinBackoff, MaxBackoff time.Duration
	MaxAttempts                                                          int
}

func (r Relay) valid() bool {
	return r.Pool != nil && r.Publish != nil && r.Poll >= time.Millisecond && r.Poll <= time.Minute &&
		r.DatabaseTimeout >= time.Millisecond && r.DatabaseTimeout <= time.Minute &&
		r.PublishTimeout >= time.Millisecond && r.PublishTimeout <= time.Minute &&
		r.Lease >= r.PublishTimeout+2*r.DatabaseTimeout && r.Lease <= 10*time.Minute &&
		r.MinBackoff >= time.Millisecond && r.MinBackoff <= r.MaxBackoff && r.MaxBackoff <= time.Hour &&
		r.MaxAttempts >= 1 && r.MaxAttempts <= 100
}

type claim struct {
	source, id, fence string
	attempts          int
	wire              []byte
}

func newFence() (string, error) {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		return "", ErrStorage
	}
	s := hex.EncodeToString(b[:])
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}

func (r Relay) db(ctx context.Context, run func(context.Context, pgx.Tx, int64) error) error {
	ctx, cancel := context.WithTimeout(ctx, r.DatabaseTimeout)
	defer cancel()
	var own error
	err := (postgres.Transaction{CleanupTimeout: r.DatabaseTimeout}).Run(ctx, r.Pool, func(ctx context.Context, tx pgx.Tx) error {
		id, err := Scope(ctx, tx)
		if err != nil {
			return err
		}
		own = run(ctx, tx, id)
		return own
	})
	if errors.Is(own, ErrStaleLease) && !errors.Is(err, postgres.ErrRollbackFailed) {
		return ErrStaleLease
	}
	return storage(ctx, err)
}

func (r Relay) next(ctx context.Context) (claim, error) {
	fence, err := newFence()
	if err != nil {
		return claim{}, err
	}
	c := claim{fence: fence}
	err = r.db(ctx, func(ctx context.Context, tx pgx.Tx, id int64) error {
		// If the final publisher crashed, retain its event in terminal state for
		// investigation; do not assert that it wasn't delivered.
		_, err := tx.Exec(ctx, `
  WITH dead AS (
    SELECT tenant,source,id FROM ybf_events.outbox WHERE tenant=$1
    AND published IS NULL AND terminal IS NULL AND attempts >= $2
    AND (leased_until IS NULL OR leased_until <= statement_timestamp())
    ORDER BY created LIMIT 16 FOR UPDATE SKIP LOCKED
  )
  UPDATE ybf_events.outbox o SET terminal=statement_timestamp(),reason='exhausted',fence=NULL,leased_until=NULL
  FROM dead d WHERE (o.tenant,o.source,o.id)=(d.tenant,d.source,d.id)`, id, r.MaxAttempts)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
  WITH candidate AS (
   SELECT tenant,source,id FROM ybf_events.outbox WHERE tenant=$1
   AND published IS NULL AND terminal IS NULL AND attempts < $2 AND available<=statement_timestamp()
   AND (leased_until IS NULL OR leased_until<=statement_timestamp())
   ORDER BY available, created, source,id LIMIT 1 FOR UPDATE SKIP LOCKED
  )
  UPDATE ybf_events.outbox o SET fence=$3::uuid, leased_until=statement_timestamp()+$4*interval '1 millisecond',
  attempts=o.attempts+1 FROM candidate c WHERE (o.tenant,o.source,o.id)=(c.tenant,c.source,c.id)
  RETURNING o.source,o.id,o.attempts,o.wire`, id, r.MaxAttempts, fence, r.Lease.Milliseconds()).Scan(&c.source, &c.id, &c.attempts, &c.wire)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return c, err
}

func (r Relay) finish(ctx context.Context, c claim, outcome Outcome, reason string, delay time.Duration) error {
	return r.db(ctx, func(ctx context.Context, tx pgx.Tx, id int64) error {
		tag, err := tx.Exec(ctx, `
    UPDATE ybf_events.outbox SET
    published=CASE WHEN $5='published' THEN statement_timestamp() ELSE NULL END,
    terminal=CASE WHEN $5='terminal' THEN statement_timestamp() ELSE NULL END,
    available=statement_timestamp()+$6*interval '1 millisecond',
    reason=NULLIF($7,''), fence=NULL, leased_until=NULL
    WHERE tenant=$1 AND source=$2 AND id=$3 AND fence=$4::uuid AND leased_until>statement_timestamp()`,
			id, c.source, c.id, c.fence, string(outcome), delay.Milliseconds(), reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrStaleLease
		}
		return nil
	})
}

func (r Relay) retryDelay(n int) time.Duration {
	d := r.MinBackoff
	for j := 1; j < n && d < r.MaxBackoff; j++ {
		d = min(d*2, r.MaxBackoff)
	}
	return max(r.MinBackoff, d/2+time.Duration(randv(d-d/2)))
}

func randv(d time.Duration) int64 { return rand.Int64N(int64(d) + 1) }

// Once runs one fenced attempt. Transaction commit precedes network work.
func (r Relay) Once(ctx context.Context) (bool, error) {
	if !r.valid() {
		return false, ErrConfiguration
	}
	c, err := r.next(ctx)
	if err != nil || c.wire == nil {
		return false, err
	}
	start := time.Now()
	publication, cancel := context.WithTimeout(ctx, r.PublishTimeout)
	if err = publication.Err(); err == nil {
		err = r.Publish(publication, c.wire)
	}
	cancel()
	if ctx.Err() != nil {
		return true, ctx.Err()
	} // untouched lease becomes recoverable
	outcome, reason, delay := Published, "", time.Duration(0)
	if err != nil {
		outcome, reason, delay = Retry, "transient", r.retryDelay(c.attempts)
		if errors.Is(err, events.ErrAmbiguous) {
			outcome, reason = Ambiguous, "ambiguous"
		}
		if errors.Is(err, events.ErrPermanent) {
			outcome, reason = Parked, "permanent"
		} else if c.attempts >= r.MaxAttempts {
			outcome = Parked
		}
	}
	if err := r.finish(ctx, c, outcome, reason, delay); err != nil {
		return true, err
	}
	if r.Observe != nil {
		r.Observe(Observation{outcome, time.Since(start)})
	}
	return true, nil
}

// Run polls without an unbounded queue. One invocation has exactly one
// in-flight publication; concurrent replicas share the DB via fenced claims.
func (r Relay) Run(ctx context.Context) error {
	if !r.valid() {
		return ErrConfiguration
	}
	for {
		worked, err := r.Once(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, events.ErrForbidden) {
			return err
		}
		d := r.Poll
		if err == nil && worked {
			continue
		}
		timer := time.NewTimer(d + time.Duration(randv(d/2)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Backlog reports tenant-scoped unpublished work; call sparingly on a
// telemetry cadence rather than polling for every request. Terminal records
// remain charged but are not queued to publish.
func (r Relay) Backlog(ctx context.Context) (pending int64, oldest time.Duration, err error) {
	if !r.valid() {
		return 0, 0, ErrConfiguration
	}
	var seconds float64
	err = r.db(ctx, func(ctx context.Context, tx pgx.Tx, id int64) error {
		return tx.QueryRow(ctx, `SELECT count(*),
   coalesce(extract(epoch FROM (statement_timestamp()-min(created))),0)::float8
   FROM ybf_events.outbox WHERE tenant=$1 AND published IS NULL AND terminal IS NULL`, id).Scan(&pending, &seconds)
	})
	return pending, time.Duration(seconds * float64(time.Second)), err
}
