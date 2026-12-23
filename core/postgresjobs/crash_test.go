package postgresjobs

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestCrashChild(t *testing.T) {
	boundary := os.Getenv("YBF_D4_CRASH_CHILD")
	if boundary == "" {
		t.Skip("subprocess only")
	}
	pool := as(t, os.Getenv("YBF_D4_DISPOSABLE_DSN"), "d4lab")
	block := func() {
		fmt.Println("SYNC " + boundary)
		<-time.After(time.Minute)
	}
	s, e := New(pool, 200*time.Millisecond, definition(func(ctx context.Context, tx pgx.Tx, j Job) error {
		if e := effect(ctx, tx, j); e != nil {
			return e
		}
		if boundary == "effect" {
			block()
		}
		return nil
	}))
	if e != nil {
		t.Fatal(e)
	}
	w := Runtime{store: s, cfg: workerConfig(1)}
	w.cfg.Workers = 1
	w.cfg.Lease = 1200 * time.Millisecond
	l, changed, e := w.claim(trusted(1))
	if e != nil || !changed || l.ID != boundary {
		t.Fatalf("claim %v %t %v", l.ID, changed, e)
	}
	if boundary == "claim" {
		block()
	}
	if outcome := w.run(trusted(1), l); outcome != "succeeded" {
		t.Fatalf("outcome %s", outcome)
	}
	if boundary == "commit" {
		block()
	}
}

func TestSIGKILLBoundaries(t *testing.T) {
	owner, pool := setup(t)
	for _, boundary := range []string{"claim", "effect", "commit"} {
		t.Run(boundary, func(t *testing.T) {
			s, e := New(pool, 200*time.Millisecond, definition(effect))
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.Enqueue(trusted(1), req(boundary)); e != nil {
				t.Fatal(e)
			}
			lifetime, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(lifetime, os.Args[0], "-test.run=^TestCrashChild$", "-test.v")
			cmd.Env = append(os.Environ(), "YBF_D4_CRASH_CHILD="+boundary)
			pipe, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			cmd.Stderr = cmd.Stdout
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			scan := bufio.NewScanner(pipe)
			var log strings.Builder
			signal := false
			for scan.Scan() {
				if scan.Text() == "SYNC "+boundary {
					signal = true
					break
				}
				fmt.Fprintln(&log, scan.Text())
			}
			kill := cmd.Process.Kill()
			wait := cmd.Wait()
			if !signal || kill != nil || wait == nil {
				t.Fatalf("did not reach crash boundary: %s, kill=%v wait=%v", log.String(), kill, wait)
			}
			var before int
			if e = owner.QueryRow(context.Background(), "SELECT count(*) FROM d4_effects WHERE tenant=1 AND id=$1", boundary).Scan(&before); e != nil {
				t.Fatal(e)
			}
			if (boundary == "commit" && before != 1) || (boundary != "commit" && before != 0) {
				t.Fatalf("effects at crash: %d", before)
			}
			w, e := s.Start(context.Background(), workerConfig(1))
			if e != nil {
				t.Fatal(e)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if e := w.Shutdown(ctx); e != nil {
					t.Error(e)
				}
			}()
			st := await(t, s, boundary, "succeeded")
			if (boundary == "commit" && st.Attempts != 1) || (boundary != "commit" && st.Attempts != 2) {
				t.Fatalf("unexpected attempts %d", st.Attempts)
			}
			var after int
			if e = owner.QueryRow(context.Background(), "SELECT count(*) FROM d4_effects WHERE tenant=1 AND id=$1", boundary).Scan(&after); e != nil || after != 1 {
				t.Fatalf("effects after recovery=%d %v", after, e)
			}
		})
	}
}
