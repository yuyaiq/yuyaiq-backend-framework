package postgresjobs

import (
	"context"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestPostgresOutage(t *testing.T) {
	dir := os.Getenv("YBF_D4_OWNED_PGDATA")
	bin := os.Getenv("YBF_D4_OWNED_PGCTL")
	if dir == "" || bin == "" {
		t.Skip("requires isolated process owned by the lab harness")
	}
	owner, p := setup(t)
	dsn, e := url.Parse(os.Getenv("YBF_D4_DISPOSABLE_DSN"))
	if e != nil || dsn.Hostname() != "127.0.0.1" || dsn.Port() == "" {
		t.Fatal("outage test requires disposable loopback TCP")
	}
	options := "-h 127.0.0.1 -p " + dsn.Port() + " -c unix_socket_directories=''"
	ctx := trusted(1)
	s, e := New(p, 200*time.Millisecond, definition(effect))
	if e != nil {
		t.Fatal(e)
	}
	r := req("during-outage")
	r.RunAt = time.Now().Add(time.Second)
	if _, e = s.Enqueue(ctx, r); e != nil {
		t.Fatal(e)
	}
	w, e := s.Start(t.Context(), workerConfig(1))
	if e != nil {
		t.Fatal(e)
	}
	control := func(args ...string) {
		t.Helper()
		c, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(c, bin, append([]string{"-D", dir, "-w"}, args...)...)
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("PostgreSQL control failed: %v %s", e, b)
		}
	}
	control("-m", "fast", "stop")
	defer func() {
		if t.Failed() {
			_ = exec.Command(bin, "-D", dir, "-l", filepath.Join(dir, "outage-restart.log"), "-o", options, "-w", "start").Run()
		}
	}()
	before := time.Now()
	drain, cancel := context.WithTimeout(context.Background(), time.Second)
	if e = w.Shutdown(drain); e != nil {
		cancel()
		t.Fatal(e)
	}
	cancel()
	t.Logf("shutdown while PostgreSQL stopped: %s", time.Since(before))
	control("-l", filepath.Join(dir, "outage-restart.log"), "-o", options, "start")
	owner.Reset()
	p.Reset()
	w, e = s.Start(t.Context(), workerConfig(1))
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = w.Shutdown(c)
	}()
	if st := await(t, s, r.ID, "succeeded"); st.Attempts != 1 {
		t.Fatal(st)
	}
}
