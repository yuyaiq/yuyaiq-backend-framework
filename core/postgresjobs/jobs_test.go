package postgresjobs

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

func setup(t testing.TB) (*pgxpool.Pool, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("YBF_D4_DISPOSABLE_DSN")
	if dsn == "" {
		t.Skip("set YBF_D4_DISPOSABLE_DSN to a fresh, isolated PostgreSQL database")
	}
	ctx := context.Background()
	owner, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(owner.Close)
	var exists bool
	if e = owner.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='ybf_jobs')").Scan(&exists); e != nil {
		t.Fatal(e)
	}
	if exists {
		t.Fatal("database is not fresh; use a new disposable database")
	}
	sql, e := Migrations.ReadFile("migrations/00001_jobs.sql")
	if e != nil {
		t.Fatal(e)
	}
	up, _, _ := strings.Cut(string(sql), "-- +goose Down")
	if _, e = owner.Exec(ctx, up); e != nil {
		t.Fatal(e)
	}
	setup := `
 CREATE ROLE d4lab NOLOGIN;
 CREATE ROLE d4lab_other NOLOGIN;
 CREATE ROLE d4lab_submit NOLOGIN;
 INSERT INTO ybf_jobs.access SELECT 'd4lab',1,x FROM unnest(ARRAY['enqueue','work','inspect','recover']) AS x;
 INSERT INTO ybf_jobs.access SELECT 'd4lab_other',2,x FROM unnest(ARRAY['enqueue','work','inspect','recover']) AS x;
 INSERT INTO ybf_jobs.access VALUES ('d4lab_submit',1,'enqueue');
 INSERT INTO ybf_jobs.quota(tenant,max_rows) VALUES (1,100),(2,100);
 GRANT USAGE ON SCHEMA ybf_jobs TO d4lab,d4lab_other,d4lab_submit;
 GRANT EXECUTE ON FUNCTION ybf_jobs.allowed(bigint,text[]) TO d4lab,d4lab_other,d4lab_submit;
 GRANT SELECT(tenant,id,kind,version,state,reason,attempts,recoveries,available_at,deadline,identity_hash),INSERT(tenant,id,kind,version,mode,payload,identity_hash,available_at,deadline,max_attempts) ON ybf_jobs.job TO d4lab,d4lab_other;
 GRANT EXECUTE ON FUNCTION ybf_jobs.take_job(bigint,bigint,bigint),ybf_jobs.lock_job(bigint,text,bigint,uuid),ybf_jobs.complete_job(bigint,text,bigint,uuid),ybf_jobs.fail_job(bigint,text,bigint,uuid,boolean,bigint),
   ybf_jobs.requeue_dead(bigint,text,integer,timestamptz),ybf_jobs.cancel_queued(bigint,text),ybf_jobs.resolve_uncertain(bigint,text,boolean),ybf_jobs.prune_jobs(bigint,timestamptz,integer) TO d4lab,d4lab_other;
 GRANT INSERT(tenant,id,kind,version,mode,payload,identity_hash,available_at,deadline,max_attempts),SELECT(id,tenant,identity_hash) ON ybf_jobs.job TO d4lab_submit;
 CREATE TABLE d4_effects (tenant bigint NOT NULL,id text NOT NULL, PRIMARY KEY(tenant,id));
 ALTER TABLE d4_effects ENABLE ROW LEVEL SECURITY;
 ALTER TABLE d4_effects FORCE ROW LEVEL SECURITY;
 CREATE POLICY scoped ON d4_effects USING(ybf_jobs.allowed(tenant,ARRAY['work'])) WITH CHECK(ybf_jobs.allowed(tenant,ARRAY['work']));
 GRANT SELECT,INSERT ON d4_effects TO d4lab,d4lab_other;
 `
	if _, e = owner.Exec(ctx, setup); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		_, err := owner.Exec(ctx, "DROP SCHEMA ybf_jobs CASCADE; DROP TABLE d4_effects; DROP ROLE d4lab,d4lab_other,d4lab_submit")
		if err != nil {
			t.Error(err)
		}
	})
	return owner, as(t, dsn, "d4lab")
}

func as(t testing.TB, dsn, role string) *pgxpool.Pool {
	t.Helper()
	c, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	c.MaxConns = 5
	c.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, e := conn.Exec(ctx, "SET SESSION AUTHORIZATION "+pgx.Identifier{role}.Sanitize())
		return e
	}
	p, e := pgxpool.NewWithConfig(context.Background(), c)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(p.Close)
	return p
}

func trusted(id int64) context.Context {
	return tenant.WithTrustedScope(context.Background(), tenant.Scope{TenantID: id, CallerID: "fixture"})
}

func req(id string) Request {
	return Request{ID: id, Kind: "snapshot", Version: 1, Payload: json.RawMessage(`{"data":"synthetic"}`), Deadline: time.Now().Add(30 * time.Second), MaxAttempts: 2}
}

func definition(fn func(context.Context, pgx.Tx, Job) error) Definition {
	return Definition{Kind: "snapshot", Version: 1, Mode: Local, Validate: func(b json.RawMessage) error {
		var p struct{ Data string }
		if json.Unmarshal(b, &p) != nil || p.Data == "" {
			return ErrInvalid
		}
		return nil
	}, Local: fn}
}
func effect(ctx context.Context, tx pgx.Tx, j Job) error {
	_, e := tx.Exec(ctx, "INSERT INTO d4_effects(tenant,id) VALUES($1,$2)", j.Tenant, j.ID)
	return e
}
func workerConfig(t int64) Config {
	return Config{Scope: tenant.Scope{TenantID: t, CallerID: "fixture-worker"}, Workers: 2, Poll: 8 * time.Millisecond, WorkTimeout: time.Second, Lease: 2 * time.Second, MinBackoff: 15 * time.Millisecond, MaxBackoff: 80 * time.Millisecond}
}
func await(t testing.TB, s *Store, id, target string) Status {
	t.Helper()
	deadline := time.After(8 * time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline:
			t.Fatalf("job %s did not reach %s", id, target)
		case <-tick.C:
			st, e := s.Inspect(trusted(1), id)
			if e != nil {
				t.Fatal(e)
			}
			if st.State == target {
				return st
			}
		}
	}
}
func TestInvalidConfig(t *testing.T) {
	if _, e := New(nil, time.Second); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if validName("invalid:key", 128) || !validName("allowed.type_1", 64) {
		t.Fatal("identifier validation")
	}
}

func TestPostgreSQL(t *testing.T) {
	owner, pool := setup(t)
	ctx := trusted(1)
	var retried atomic.Int32
	s, e := New(pool, 250*time.Millisecond, definition(func(ctx context.Context, tx pgx.Tx, j Job) error {
		if e := effect(ctx, tx, j); e != nil {
			return e
		}
		if j.ID == "retry" && retried.Add(1) == 1 {
			return errors.New("synthetic failure")
		}
		if j.ID == "dead" {
			return errors.New("synthetic failure")
		}
		return nil
	}), Definition{Kind: "remote", Version: 1, Mode: UnsafeRemote, Validate: func(json.RawMessage) error { return nil }, Remote: func(context.Context, Job) error { return ErrAmbiguous }})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Enqueue(context.Background(), req("reject")); !errors.Is(e, ErrForbidden) {
		t.Fatalf("untrusted %v", e)
	}
	if _, e = s.Enqueue(trusted(2), req("reject")); !errors.Is(e, ErrForbidden) {
		t.Fatalf("cross tenant %v", e)
	}
	submit := as(t, os.Getenv("YBF_D4_DISPOSABLE_DSN"), "d4lab_submit")
	enqueueOnly, e := New(submit, 250*time.Millisecond, definition(effect))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = enqueueOnly.Enqueue(ctx, req("submit")); e != nil {
		t.Fatal(e)
	}
	if _, e = enqueueOnly.Inspect(ctx, "submit"); !errors.Is(e, ErrForbidden) {
		t.Fatalf("inspect authorization %v", e)
	}
	if _, e = enqueueOnly.RequeueDead(ctx, "dead", 0, time.Now().Add(time.Minute)); !errors.Is(e, ErrForbidden) {
		t.Fatalf("recover authorization %v", e)
	}
	p2 := as(t, os.Getenv("YBF_D4_DISPOSABLE_DSN"), "d4lab_other")
	s2, e := New(p2, 250*time.Millisecond, definition(effect))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s2.Enqueue(trusted(2), req("submit")); e != nil {
		t.Fatal(e)
	}
	if _, e = s2.Inspect(trusted(2), "retry"); !errors.Is(e, ErrNotFound) {
		t.Fatalf("tenant row %v", e)
	}
	w2, e := s2.Start(t.Context(), workerConfig(2))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = w2.Shutdown(c)
	}()

	invalid := req("invalid")
	invalid.Payload = make([]byte, MaxPayload+1)
	if _, e = s.Enqueue(ctx, invalid); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}

	ds := req("dedup")
	var dupe atomic.Int32
	var g sync.WaitGroup
	for range 8 {
		g.Go(func() {
			d, e := s.Enqueue(ctx, ds)
			if e != nil {
				t.Error(e)
			}
			if d {
				dupe.Add(1)
			}
		})
	}
	g.Wait()
	if dupe.Load() != 7 {
		t.Fatalf("duplicates %d", dupe.Load())
	}
	ds.Payload = []byte(`{"data":"changed"}`)
	if _, e = s.Enqueue(ctx, ds); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}

	errRollback := errors.New("rollback fixture")
	e = (postgres.Transaction{CleanupTimeout: time.Second}).Run(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := scope(ctx, tx, "work"); e != nil {
			return e
		}
		if e := effect(ctx, tx, Job{Tenant: 1, Request: req("rollback")}); e != nil {
			return e
		}
		if _, e := s.EnqueueTx(ctx, tx, req("rollback")); e != nil {
			return e
		}
		return errRollback
	})
	if !errors.Is(e, errRollback) {
		t.Fatal(e)
	}
	if _, e = s.Inspect(ctx, "rollback"); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	var n int
	if e = owner.QueryRow(ctx, "SELECT count(*) FROM d4_effects WHERE id='rollback'").Scan(&n); e != nil || n != 0 {
		t.Fatalf("rollback effects=%d %v", n, e)
	}

	future := req("future")
	future.RunAt = time.Now().Add(450 * time.Millisecond)
	if _, e = s.Enqueue(ctx, future); e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{"retry", "dead", "stale", "crash"} {
		if _, e = s.Enqueue(ctx, req(id)); e != nil {
			t.Fatal(e)
		}
	}
	remote := req("ambiguous")
	remote.Kind = "remote"
	if _, e = s.Enqueue(ctx, remote); e != nil {
		t.Fatal(e)
	}
	// Claim-order reference starts with submit; simulate a killed owner by
	// reserving it with a deadline in the past and retaining the original fence.
	if _, e = owner.Exec(ctx, `UPDATE ybf_jobs.job SET state='running',attempts=1,fence=1,lease_key='11111111-1111-4111-8111-111111111111',lease_until=statement_timestamp()-interval '1 second'
 WHERE tenant=1 AND id='stale'`); e != nil {
		t.Fatal(e)
	}
	old := lease{Job: Job{Request: req("stale")}, fence: 1, claimKey: "11111111-1111-4111-8111-111111111111"}
	e = s.tx(ctx, time.Second, "work", func(ctx context.Context, tx pgx.Tx, t int64) error {
		return complete(ctx, tx, t, old)
	})
	if !errors.Is(e, ErrStale) {
		t.Fatalf("stale accepted %v", e)
	}

	w, e := s.Start(context.Background(), workerConfig(1))
	if e != nil {
		t.Fatal(e)
	}
	shutdown := func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if e := w.Shutdown(c); e != nil {
			t.Error(e)
		}
	}
	defer shutdown()
	st, e := s.Inspect(ctx, "future")
	if e != nil || st.State != "queued" {
		t.Fatalf("deferred %v %v", st, e)
	}
	if st = await(t, s, "retry", "succeeded"); st.Attempts != 2 {
		t.Fatal(st)
	}
	if st = await(t, s, "dead", "dead"); st.Attempts != 2 || st.Reason != "exhausted" {
		t.Fatal(st)
	}
	if st = await(t, s, "ambiguous", "uncertain"); st.Attempts != 1 {
		t.Fatal(st)
	}
	if st = await(t, s, "stale", "succeeded"); st.Attempts != 2 {
		t.Fatal(st)
	}
	await(t, s, "future", "succeeded")
	if _, e = s.RequeueDead(ctx, "ambiguous", 0, time.Now().Add(time.Minute)); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	d, e := s.RequeueDead(ctx, "dead", 0, time.Now().Add(time.Minute))
	if !d || e != nil {
		t.Fatal(d, e)
	}
	d, e = s.RequeueDead(ctx, "dead", 0, time.Now().Add(time.Minute))
	if d || e != nil {
		t.Fatal(d, e)
	}
	if e = owner.QueryRow(ctx, "SELECT count(*) FROM d4_effects WHERE tenant=1 AND id='retry'").Scan(&n); e != nil || n != 1 {
		t.Fatalf("retry effects=%d %v", n, e)
	}
	if e = owner.QueryRow(ctx, "SELECT count(DISTINCT tenant) FROM d4_effects WHERE id='submit'").Scan(&n); e != nil || n != 2 {
		t.Fatalf("tenant effects=%d %v", n, e)
	}
	if e = s.ResolveUncertain(ctx, "ambiguous", true); e != nil {
		t.Fatal(e)
	}
	if e = s.ResolveUncertain(ctx, "ambiguous", true); e != nil {
		t.Fatal(e)
	}
	if e = s.ResolveUncertain(ctx, "ambiguous", false); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}

	if _, e = owner.Exec(ctx, "UPDATE ybf_jobs.quota SET max_rows=used_rows WHERE tenant=1"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Enqueue(ctx, req("quota")); !errors.Is(e, ErrCapacity) {
		t.Fatalf("cap %v", e)
	}
	if d, e = s.Enqueue(ctx, Request{ID: "submit", Kind: "snapshot", Version: 1, Payload: []byte(`{"data":"x"}`), Deadline: time.Now().Add(time.Second), MaxAttempts: 2}); d || !errors.Is(e, ErrConflict) {
		t.Fatalf("dupe at quota %t %v", d, e)
	}
}
