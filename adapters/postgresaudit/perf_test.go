package postgresaudit

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
)

func TestLocalLatencySample(t *testing.T) {
	if os.Getenv("YBF_AUDIT_PERF") != "1" {
		t.Skip("requires explicit local performance run")
	}
	s, _ := lab(t, writer, 3*time.Second, true)
	ctx := ctxFor(83)
	prefix := fmt.Sprintf("perf-%d", time.Now().UnixNano())
	reference := event(t, ctx, "perf", prefix+"-dup", "obj", audit.Attempt)
	if _, err := s.Append(ctx, reference); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"sequential", "duplicate", "transaction", "parallel"} {
		t.Run(mode, func(t *testing.T) {
			const warm = 24
			const n = 240
			workers := 1
			if mode == "parallel" {
				workers = 6
			}
			op := func(i int) error {
				name := fmt.Sprintf("%s-%s-%d", prefix, mode, i)
				e := event(t, ctx, "perf", name, "obj", audit.Completed)
				if mode == "duplicate" {
					e = reference
				}
				if mode == "transaction" {
					_, err := s.Mandatory(ctx, e, func(c context.Context, tx pgx.Tx) error {
						_, err := tx.Exec(c, "INSERT INTO lab_shipment(id) VALUES ($1)", name)
						return err
					})
					return err
				}
				_, err := s.Append(ctx, e)
				return err
			}
			for i := range warm {
				if err := op(-i - 1); err != nil {
					t.Fatal(err)
				}
			}
			samples := make([]time.Duration, n)
			start := time.Now()
			var wg sync.WaitGroup
			for w := range workers {
				wg.Go(func() {
					for i := w; i < n; i += workers {
						begin := time.Now()
						if err := op(i); err != nil {
							t.Error(err)
						}
						samples[i] = time.Since(begin)
					}
				})
			}
			wg.Wait()
			wall := time.Since(start)
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			t.Logf("scenario=%s n=%d warm=%d concurrency=%d p50=%s p95=%s p99=%s ops_sec=%.1f", mode, n, warm, workers, samples[n*50/100-1], samples[n*95/100-1], samples[n*99/100-1], float64(n)/wall.Seconds())
		})
	}
}
