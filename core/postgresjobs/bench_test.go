package postgresjobs

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestFocusedBaseline(t *testing.T) {
	if os.Getenv("YBF_D4_BENCH") != "1" {
		t.Skip("opt-in compact native durable benchmark")
	}
	owner, pool := setup(t)
	profile := configuredServerPerf(t, owner, pool)
	if _, e := owner.Exec(t.Context(), "UPDATE ybf_jobs.quota SET max_rows=1000"); e != nil {
		t.Fatal(e)
	}
	for _, size := range []int{256, 8192} {
		for _, concurrency := range []int{1, 4} {
			t.Run(fmt.Sprintf("%dB-c%d", size, concurrency), func(t *testing.T) {
				n := 75
				if profile != nil {
					n = 400
				}
				ts := make([]time.Time, n)
				enqueue := make([]time.Duration, n)
				end := make([]time.Duration, n)
				started := make([]time.Time, n)
				raw := append([]byte(`{"data":"`), make([]byte, size-11)...)
				for j := 9; j < len(raw); j++ {
					raw[j] = 'a'
				}
				raw = append(raw, '"', '}')
				var i atomic.Int32
				var g sync.WaitGroup
				ctx := trusted(1)
				s, e := New(pool, 300*time.Millisecond, definition(func(ctx context.Context, tx pgx.Tx, j Job) error {
					if !json.Valid(j.Payload) {
						return ErrPermanent
					}
					id, e := strconv.Atoi(j.ID[strings.LastIndexByte(j.ID, '_')+1:])
					if e != nil || id < 0 || id >= n {
						return ErrPermanent
					}
					started[id] = time.Now()
					return effect(ctx, tx, j)
				}))
				if e != nil {
					t.Fatal(e)
				}
				prefix := fmt.Sprintf("p%d_%d_", size, concurrency)
				var first, last runtime.MemStats
				if profile != nil {
					profile.start(t)
				}
				runtime.ReadMemStats(&first)
				start := time.Now()
				for range concurrency {
					g.Go(func() {
						for j := int(i.Add(1)) - 1; j < n; j = int(i.Add(1)) - 1 {
							r := req(fmt.Sprintf("%s%d", prefix, j))
							r.Payload = raw
							ts[j] = time.Now()
							if _, e := s.Enqueue(ctx, r); e != nil {
								t.Error(e)
								return
							}
							enqueue[j] = time.Since(ts[j])
						}
					})
				}
				g.Wait()
				beforeRecovery := time.Now()
				cfg := workerConfig(1)
				cfg.Workers = concurrency
				w, e := s.Start(t.Context(), cfg)
				if e != nil {
					t.Fatal(e)
				}
				waitBudget := 10 * time.Second
				if profile != nil {
					waitBudget = 25 * time.Second
				}
				if e := pollCompleteWithin(t.Context(), owner, prefix, n, waitBudget); e != nil {
					t.Fatal(e)
				}
				recovered := time.Since(beforeRecovery)
				elapsed := time.Since(start)
				if profile != nil {
					profile.endMeasurement(t)
				}
				shutdown, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if e = w.Shutdown(shutdown); e != nil {
					t.Fatal(e)
				}
				if profile != nil {
					profile.finish(t, n)
				}
				waits := make([]time.Duration, n)
				for j := range n {
					if started[j].IsZero() {
						t.Fatal("missing handler start")
					}
					waits[j] = started[j].Sub(ts[j])
					var finish time.Time
					if e := owner.QueryRow(t.Context(), "SELECT finished_at FROM ybf_jobs.job WHERE tenant=1 AND id=$1", fmt.Sprintf("%s%d", prefix, j)).Scan(&finish); e != nil {
						t.Fatal(e)
					}
					end[j] = finish.Sub(ts[j])
				}
				runtime.ReadMemStats(&last)
				slices.Sort(enqueue)
				slices.Sort(end)
				slices.Sort(waits)
				q := func(ds []time.Duration, p int) time.Duration { return ds[(len(ds)*p+99)/100-1] }
				t.Logf("D4_PROFILE n=%d bytes=%d concurrency=%d enqueue_p50=%s enqueue_p95=%s enqueue_p99=%s to_start_p50=%s to_start_p95=%s to_start_p99=%s to_terminal_stamp_p50=%s to_terminal_stamp_p95=%s to_terminal_stamp_p99=%s drain=%s drain_jobs_s=%.1f all_jobs_s=%.1f heap_bytes=%d goroutines=%d pool_total=%d allocs_per_job=%.1f",
					n, len(raw), concurrency, q(enqueue, 50), q(enqueue, 95), q(enqueue, 99), q(waits, 50), q(waits, 95), q(waits, 99), q(end, 50), q(end, 95), q(end, 99), recovered, float64(n)/recovered.Seconds(), float64(n)/elapsed.Seconds(), last.HeapAlloc, runtime.NumGoroutine(), pool.Stat().TotalConns(), float64(last.Mallocs-first.Mallocs)/float64(n))

			})
		}
	}
}

func pollComplete(parent context.Context, p interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, prefix string, n int) error {
	return pollCompleteWithin(parent, p, prefix, n, 10*time.Second)
}

func pollCompleteWithin(parent context.Context, p interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, prefix string, n int, budget time.Duration) error {
	ctx, stop := context.WithTimeout(parent, budget)
	defer stop()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		var done int
		if e := p.QueryRow(ctx, "SELECT count(*) FROM ybf_jobs.job WHERE state='succeeded' AND starts_with(id,$1)", prefix).Scan(&done); e != nil {
			return e
		}
		if done == n {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-poll.C:
		}
	}
}
