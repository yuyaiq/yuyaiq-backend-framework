package postgresjobs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
)

func TestCapacityAndShutdown(t *testing.T) {
	owner, pool := setup(t)
	if _, e := owner.Exec(t.Context(), "UPDATE ybf_jobs.quota SET max_rows=8 WHERE tenant=1"); e != nil {
		t.Fatal(e)
	}
	gate := make(chan struct{})
	started := make(chan struct{}, 8)
	var active, peak atomic.Int32
	s, e := New(pool, 250*time.Millisecond, Definition{
		Kind: "snapshot", Version: 1, Mode: IdempotentRemote, Validate: definition(effect).Validate,
		Remote: func(ctx context.Context, j Job) error {
			a := active.Add(1)
			defer active.Add(-1)
			for p := peak.Load(); a > p && !peak.CompareAndSwap(p, a); p = peak.Load() {
			}
			started <- struct{}{}
			select {
			case <-gate:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if e != nil {
		t.Fatal(e)
	}
	ctx := trusted(1)
	for i := range 8 {
		if _, e = s.Enqueue(ctx, req(fmt.Sprintf("held_%d", i))); e != nil {
			t.Fatal(e)
		}
	}
	cfg := workerConfig(1)
	cfg.Workers = 3
	cfg.WorkTimeout = 8 * time.Second
	cfg.Lease = 10 * time.Second
	w, e := s.Start(t.Context(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = w.Shutdown(c)
	}()
	for range 3 {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("workers not active")
		}
	}
	var reject, bad atomic.Int32
	var g sync.WaitGroup
	stopAt := time.Now().Add(3 * time.Second)
	for i := range 4 {
		g.Go(func() {
			for j := 0; time.Now().Before(stopAt); j++ {
				_, e := s.Enqueue(ctx, req(fmt.Sprintf("over_%d_%d", i, j)))
				if errors.Is(e, ErrCapacity) {
					reject.Add(1)
				} else {
					bad.Add(1)
				}
				time.Sleep(12 * time.Millisecond)
			}
		})
	}
	g.Wait()
	if bad.Load() != 0 || reject.Load() < 100 || peak.Load() != 3 {
		t.Fatal(reject.Load(), bad.Load(), peak.Load())
	}
	e = (postgres.Transaction{CleanupTimeout: time.Second}).Run(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		if _, e := scope(ctx, tx, "work"); e != nil {
			return e
		}
		if e := effect(ctx, tx, Job{Tenant: 1, Request: req("quota-rollback")}); e != nil {
			return e
		}
		_, e := s.EnqueueTx(ctx, tx, req("quota-rollback"))
		return e
	})
	if !errors.Is(e, ErrCapacity) {
		t.Fatal(e)
	}
	var output int
	if e = owner.QueryRow(t.Context(), "SELECT count(*) FROM d4_effects WHERE id='quota-rollback'").Scan(&output); e != nil || output != 0 {
		t.Fatal(output, e)
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	rss := "unavailable"
	if b, e := os.ReadFile("/proc/self/statm"); e == nil {
		if fields := strings.Fields(string(b)); len(fields) > 1 {
			if pages, e := strconv.ParseInt(fields[1], 10, 64); e == nil {
				rss = strconv.FormatInt(pages*int64(os.Getpagesize()), 10)
			}
		}
	}
	close(gate)
	if e = pollComplete(t.Context(), owner, "held_", 8); e != nil {
		t.Fatal(e)
	}
	before := time.Now()
	var stops sync.WaitGroup
	for range 4 {
		stops.Go(func() {
			c, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if e := w.Shutdown(c); e != nil {
				t.Error(e)
			}
		})
	}
	stops.Wait()
	t.Logf("saturation=3s retained=8 rejects=%d max_handlers=%d max_pool_config=5 pool_at_end=%d heap_at_saturation_bytes=%d rss_at_saturation_bytes=%s proc_goroutines_after_shutdown=%d shutdown=%s", reject.Load(), peak.Load(), pool.Stat().TotalConns(), memory.HeapAlloc, rss, runtime.NumGoroutine(), time.Since(before))
}

func TestClaimPlan(t *testing.T) {
	owner, _ := setup(t)
	_, e := owner.Exec(t.Context(), `
 UPDATE ybf_jobs.quota SET max_rows=15000 WHERE tenant=1;
 INSERT INTO ybf_jobs.job(tenant,id,kind,version,mode,payload,identity_hash,state,available_at,deadline,max_attempts,finished_at)
 SELECT 1,'plan-'||i,'snapshot',1,'local','{}',repeat('a',32)::bytea,
 CASE WHEN i<=200 THEN 'queued' ELSE 'succeeded' END,
 statement_timestamp()-i*interval '1 second',statement_timestamp()+interval '2 hours',3,
 CASE WHEN i>200 THEN statement_timestamp() END
 FROM generate_series(1,12000) AS i;
 ANALYZE ybf_jobs.job;
 `)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := owner.Query(t.Context(), `
 EXPLAIN (ANALYZE,BUFFERS) SELECT id FROM ybf_jobs.job
 WHERE tenant=1 AND state='queued' AND available_at<=statement_timestamp()
 ORDER BY available_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if e = rows.Scan(&line); e != nil {
			t.Fatal(e)
		}
		fmt.Fprintln(&plan, line)
	}
	if rows.Err() != nil || !strings.Contains(plan.String(), "job_due") {
		t.Fatalf("claim plan: %s, %v", plan.String(), rows.Err())
	}
	t.Log(plan.String())
}
