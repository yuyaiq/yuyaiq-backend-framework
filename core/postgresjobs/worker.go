package postgresjobs

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

type Observation struct {
	Outcome  string // bounded vocabulary; no tenant, ID, payload or raw error.
	Duration time.Duration
}

type Config struct {
	Scope                                            tenant.Scope // authenticated workload, one tenant per Runtime
	Workers                                          int
	Poll, WorkTimeout, Lease, MinBackoff, MaxBackoff time.Duration
	Observe                                          func(Observation) // optional, synchronous, must return promptly
}

type Runtime struct {
	store *Store
	cfg   Config
	stop  context.CancelFunc
	done  chan struct{}
}

func (s *Store) Start(ctx context.Context, c Config) (*Runtime, error) {
	if c.Scope.TenantID < 1 || c.Scope.CallerID == "" || c.Workers < 1 || c.Workers > 64 ||
		c.Workers > int(s.pool.Config().MaxConns) || c.Poll < time.Millisecond || c.Poll > time.Minute ||
		c.WorkTimeout < time.Millisecond || c.WorkTimeout > time.Minute ||
		c.Lease < c.WorkTimeout+2*s.timeout || c.Lease > 10*time.Minute ||
		c.MinBackoff < time.Millisecond || c.MaxBackoff < c.MinBackoff || c.MaxBackoff > time.Hour {
		return nil, ErrInvalid
	}
	ctx = tenant.WithTrustedScope(ctx, c.Scope)
	if err := s.tx(ctx, s.timeout, "work", func(context.Context, pgx.Tx, int64) error { return nil }); err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(ctx)
	w := &Runtime{store: s, cfg: c, stop: stop, done: make(chan struct{})}
	var group sync.WaitGroup
	for i := 0; i < c.Workers; i++ {
		group.Go(func() { w.loop(ctx) })
	}
	go func() { group.Wait(); close(w.done) }()
	return w, nil
}

// Shutdown is repeatable and safe concurrently. If a callback ignores its
// context, Shutdown returns the caller's timeout, not a false completion.
func (w *Runtime) Shutdown(ctx context.Context) error {
	w.stop()
	select {
	case <-w.done:
		return nil
	default:
	}
	select {
	case <-w.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *Runtime) loop(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for ctx.Err() == nil {
		more, outcome := w.step(ctx)
		if more {
			continue
		}
		delay := w.cfg.Poll
		if outcome == "storage" {
			delay = max(delay, w.cfg.MinBackoff)
		}
		timer.Reset(delay + rand.N(delay/4+1))
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

type lease struct {
	Job
	fence    int64
	claimKey string
	until    time.Time
}

func (w *Runtime) claim(ctx context.Context) (l lease, changed bool, err error) {
	err = w.store.tx(ctx, w.store.timeout, "work", func(ctx context.Context, tx pgx.Tx, t int64) error {
		l.Tenant = t
		var payload []byte
		var status string
		e := tx.QueryRow(ctx, `SELECT COALESCE(job_id,''),COALESCE(kind,''),COALESCE(version,0),
    COALESCE(mode,''),payload,COALESCE(attempts,0),COALESCE(max_attempts,0),COALESCE(fence,0),
    COALESCE(lease_key,''),COALESCE(lease_until,statement_timestamp()),COALESCE(deadline,statement_timestamp()),state
   FROM ybf_jobs.take_job($1,$2,$3)`, t, w.cfg.Lease.Milliseconds(), w.cfg.MinBackoff.Milliseconds()).
			Scan(&l.ID, &l.Kind, &l.Version, &l.Mode, &payload, &l.Attempts, &l.MaxAttempts, &l.fence, &l.claimKey, &l.until, &l.Deadline, &status)
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		changed = true
		if status != "running" {
			l.ID = ""
		}
		l.Payload = payload
		return nil
	})
	return
}

func (w *Runtime) step(ctx context.Context) (bool, string) {
	start := time.Now()
	l, changed, err := w.claim(ctx)
	outcome := "idle"
	if err != nil {
		outcome = "storage"
	} else if l.ID != "" {
		outcome = w.run(ctx, l)
	} else if changed {
		outcome = "reaped"
	}
	if w.cfg.Observe != nil && outcome != "idle" {
		w.cfg.Observe(Observation{outcome, time.Since(start)})
	}
	return changed && err == nil && outcome != "storage", outcome
}

func invoke(fn func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrAmbiguous
		}
	}()
	return fn()
}

func (w *Runtime) run(ctx context.Context, l lease) string {
	d, ok := w.store.defs[key{l.Kind, l.Version}]
	deadline := minTime(l.Deadline, time.Now().Add(w.cfg.WorkTimeout), l.until.Add(-w.store.timeout))
	work, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	state := "succeeded"
	if !ok || d.Mode != l.Mode || d.Validate(l.Payload) != nil {
		state = "dead"
	} else if l.Mode == Local {
		effectErr := false
		err := w.store.tx(work, w.cfg.WorkTimeout, "work", func(ctx context.Context, tx pgx.Tx, t int64) error {
			var locked bool
			if e := tx.QueryRow(ctx, `SELECT ybf_jobs.lock_job($1,$2,$3,$4::text::uuid)`, t, l.ID, l.fence, l.claimKey).Scan(&locked); e != nil {
				return e
			}
			if !locked {
				return ErrStale
			}
			if e := invoke(func() error { return d.Local(ctx, tx, l.Job) }); e != nil {
				effectErr = true
				return e
			}
			return complete(ctx, tx, t, l)
		})
		if err == nil {
			return "succeeded"
		}
		// Never transition after an unknown commit. The database state, or expiry
		// followed by a new fence, will resolve the outcome.
		if errors.Is(err, ErrCommitUnknown) || errors.Is(err, ErrStale) || ctx.Err() != nil {
			return "storage"
		}
		if errors.Is(err, ErrPermanent) {
			state = "dead"
		} else if effectErr || errors.Is(err, context.DeadlineExceeded) {
			state = "queued"
		} else {
			return "storage"
		}
	} else {
		var err error
		if err = work.Err(); err == nil {
			err = invoke(func() error { return d.Remote(work, l.Job) })
		}
		if err != nil {
			switch {
			case l.Mode == UnsafeRemote:
				state = "uncertain"
			case errors.Is(err, ErrPermanent):
				state = "dead"
			default:
				state = "queued"
			}
		}
	}
	if ctx.Err() != nil {
		return "storage"
	}
	delay := w.cfg.MinBackoff
	if state == "queued" {
		for i := int32(1); i < l.Attempts; i++ {
			delay = min(w.cfg.MaxBackoff, delay*2)
		}
		delay += rand.N(min(w.cfg.MaxBackoff-delay, delay/4) + 1)
	}
	err := w.store.tx(ctx, w.store.timeout, "work", func(ctx context.Context, tx pgx.Tx, t int64) error {
		if state == "succeeded" {
			return complete(ctx, tx, t, l)
		}
		var next *string
		if e := tx.QueryRow(ctx, `SELECT ybf_jobs.fail_job($1,$2,$3,$4::text::uuid,$5,$6)`,
			t, l.ID, l.fence, l.claimKey, state == "dead", delay.Milliseconds()).Scan(&next); e != nil {
			return e
		}
		if next == nil {
			return ErrStale
		}
		state = *next
		return nil
	})
	if err != nil {
		return "storage"
	}
	return state
}

func minTime(a, b, c time.Time) time.Time {
	if b.Before(a) {
		a = b
	}
	if c.Before(a) {
		a = c
	}
	return a
}

func complete(ctx context.Context, tx pgx.Tx, t int64, l lease) error {
	var updated bool
	if e := tx.QueryRow(ctx, `SELECT ybf_jobs.complete_job($1,$2,$3,$4::text::uuid)`, t, l.ID, l.fence, l.claimKey).Scan(&updated); e != nil {
		return e
	}
	if !updated {
		return ErrStale
	}
	return nil
}
