package postgresjobs

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type cpuClock struct {
	root  int
	ticks uint64
}

type cpuSnapshot map[int]uint64

func (c cpuClock) read() (cpuSnapshot, error) {
	type stat struct {
		parent int
		cpu    uint64
	}
	readStat := func(pid int) (stat, error) {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			return stat{}, err
		}
		// comm may contain spaces or parentheses; subsequent fields are fixed.
		end := strings.LastIndexByte(string(data), ')')
		if end < 0 {
			return stat{}, fmt.Errorf("invalid process stat for PID %d", pid)
		}
		f := strings.Fields(string(data[end+1:]))
		if len(f) < 13 {
			return stat{}, fmt.Errorf("truncated process stat for PID %d", pid)
		}
		parent, err := strconv.Atoi(f[1])
		if err != nil {
			return stat{}, err
		}
		u, err := strconv.ParseUint(f[11], 10, 64)
		if err != nil {
			return stat{}, err
		}
		v, err := strconv.ParseUint(f[12], 10, 64)
		if err != nil {
			return stat{}, err
		}
		return stat{parent: parent, cpu: u + v}, nil
	}
	main, err := readStat(c.root)
	if err != nil {
		return nil, err
	}
	s := cpuSnapshot{c.root: main.cpu}
	if c.root == os.Getpid() {
		return s, nil
	} // Go's aggregate includes all threads.
	// Some Linux kernels lack the optional /proc/.../children entry.
	// Build a parent/child map using /proc/<pid>/stat instead.
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	type child struct {
		pid int
		cpu uint64
	}
	children := map[int][]child{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == c.root {
			continue
		}
		st, err := readStat(pid)
		if os.IsNotExist(err) || os.IsPermission(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		children[st.parent] = append(children[st.parent], child{pid, st.cpu})
	}
	pids := []int{c.root}
	for i := 0; i < len(pids); i++ {
		for _, c := range children[pids[i]] {
			pids = append(pids, c.pid)
			s[c.pid] = c.cpu
		}
	}
	return s, nil
}

func (c cpuClock) delta(before, after cpuSnapshot) (time.Duration, error) {
	if len(before) != len(after) {
		return 0, fmt.Errorf("process census changed: %d to %d", len(before), len(after))
	}
	var d uint64
	for pid, start := range before {
		v, found := after[pid]
		if !found || v < start {
			return 0, fmt.Errorf("process PID %d disappeared or its CPU counter reset", pid)
		}
		d += v - start
	}
	return time.Duration(d) * time.Second / time.Duration(c.ticks), nil
}

type serverPerf struct {
	owner, pool *pgxpool.Pool
	pg, goProc  cpuClock
	pgStart     cpuSnapshot
	pgEnd       cpuSnapshot
	goEnd       cpuSnapshot
	walBytes    int64
	goStart     cpuSnapshot
	lsn         string
}

func configuredServerPerf(t *testing.T, owner, pool *pgxpool.Pool) *serverPerf {
	t.Helper()
	if os.Getenv("YBF_D4_SERVER_PERF") != "1" {
		return nil
	}
	pid, err := strconv.Atoi(os.Getenv("YBF_D4_POSTMASTER_PID"))
	if err != nil || pid < 2 {
		t.Fatal("server instrumentation requires the ephemeral postmaster PID")
	}
	ticks, err := strconv.ParseUint(os.Getenv("YBF_D4_CLOCK_TICKS"), 10, 64)
	if err != nil || ticks == 0 {
		t.Fatal("server instrumentation requires getconf CLK_TCK")
	}
	p := &serverPerf{
		owner: owner, pool: pool,
		pg:     cpuClock{root: pid, ticks: ticks},
		goProc: cpuClock{root: os.Getpid(), ticks: ticks},
	}
	ctx := t.Context()
	if _, err = owner.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS pg_stat_statements"); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *serverPerf) prewarm(ctx context.Context) error {
	// Retain a stable process census. Acquire all worker connections while
	// holding previous connections, so pgx cannot recycle one connection.
	cs := make([]*pgxpool.Conn, 0, p.pool.Config().MaxConns)
	defer func() {
		for _, c := range cs {
			c.Release()
		}
	}()
	for range p.pool.Config().MaxConns {
		c, err := p.pool.Acquire(ctx)
		if err != nil {
			return err
		}
		cs = append(cs, c)
	}
	return nil
}

func (p *serverPerf) start(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	if err := p.prewarm(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.owner.Exec(ctx, "TRUNCATE ybf_jobs.recovery,ybf_jobs.job,d4_effects; UPDATE ybf_jobs.quota SET used_rows=0"); err != nil {
		t.Fatal(err)
	}
	// Include first-page images under a comparable checkpoint layout and
	// keep all setup/maintenance outside the measured workload.
	if _, err := p.owner.Exec(ctx, "CHECKPOINT"); err != nil {
		t.Fatal(err)
	}
	var idleStart, idleEnd string
	if err := p.owner.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()").Scan(&idleStart); err != nil {
		t.Fatal(err)
	}
	idle0, err := p.pg.read()
	if err != nil {
		t.Fatal(err)
	}
	idleAt := time.Now()
	time.Sleep(250 * time.Millisecond)
	idle1, err := p.pg.read()
	if err != nil {
		t.Fatal(err)
	}
	idleDuration := time.Since(idleAt)
	idleCPU, err := p.pg.delta(idle0, idle1)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.owner.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()").Scan(&idleEnd); err != nil {
		t.Fatal(err)
	}
	var idleBytes int64
	if err := p.owner.QueryRow(ctx, "SELECT pg_wal_lsn_diff($1::pg_lsn,$2::pg_lsn)::bigint", idleEnd, idleStart).Scan(&idleBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := p.owner.Exec(ctx, "SELECT pg_stat_statements_reset()"); err != nil {
		t.Fatal(err)
	}
	if err := p.owner.QueryRow(ctx, "SELECT pg_current_wal_insert_lsn()").Scan(&p.lsn); err != nil {
		t.Fatal(err)
	}
	if p.pgStart, err = p.pg.read(); err != nil {
		t.Fatal(err)
	}
	if p.goStart, err = p.goProc.read(); err != nil {
		t.Fatal(err)
	}
	t.Logf("D4_IDLE duration_ms=%.3f pg_cpu_ms=%.3f wal_bytes=%d", millis(idleDuration), millis(idleCPU), idleBytes)
}

func millis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

type sqlCount struct {
	calls, wal int64
}

func classifySQL(query string, worker bool) string {
	q := strings.ToLower(strings.TrimSpace(query))
	if !worker {
		if strings.HasPrefix(q, "select count(*) from ybf_jobs.job where state=") {
			return "harness_poll"
		}
		// Snapshot/reset/checkpoint and all other setup/verification SQL are
		// separately visible to the collector; none is attributed to workers.
		return "control"
	}
	switch {
	case q == "begin" || q == "commit" || q == "rollback":
		return q
	case strings.HasPrefix(q, "select set_config("), strings.HasPrefix(q, "select ybf_jobs.allowed("):
		return "scope"
	case strings.HasPrefix(q, "insert into ybf_jobs.job"), strings.HasPrefix(q, "select identity_hash"):
		return "enqueue"
	case strings.HasPrefix(q, "with expired as"):
		return "lease_scan"
	case strings.HasPrefix(q, "with due as"), strings.Contains(q, "from ybf_jobs.take_job("):
		return "claim_poll"
	case strings.HasPrefix(q, "select ybf_jobs.lock_job("), strings.HasPrefix(q, "select ") && strings.Contains(q, "from ybf_jobs.job where tenant=") && strings.HasSuffix(q, "for update"):
		return "lease_fence"
	case strings.HasPrefix(q, "insert into d4_effects"):
		return "effect"
	case strings.HasPrefix(q, "update ybf_jobs.job set state="), strings.HasPrefix(q, "select ybf_jobs.complete_job("), strings.HasPrefix(q, "select ybf_jobs.fail_job("):
		return "confirmation"
	default:
		return "unexpected"
	}
}

func (p *serverPerf) endMeasurement(t *testing.T) {
	t.Helper()
	// Sample as soon as the last durable effect is visible. Do this before
	// shutdown, which can cancel an empty claim and tear down its backend.
	var err error
	if p.pgEnd, err = p.pg.read(); err != nil {
		t.Fatal(err)
	}
	if p.goEnd, err = p.goProc.read(); err != nil {
		t.Fatal(err)
	}
	if err := p.owner.QueryRow(t.Context(), "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::pg_lsn)::bigint", p.lsn).Scan(&p.walBytes); err != nil {
		t.Fatal(err)
	}
}

func (p *serverPerf) finish(t *testing.T, jobs int) {
	t.Helper()
	pgCPU, err := p.pg.delta(p.pgStart, p.pgEnd)
	if err != nil {
		t.Fatal(err)
	}
	goCPU, err := p.goProc.delta(p.goStart, p.goEnd)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	// Read statements after the workers stopped; a trailing empty claim
	// (possibly cancelled) can be counted slightly beyond the CPU/WAL cutoff.
	rows, err := p.owner.Query(ctx, `
 SELECT s.query, s.userid = 'd4lab'::regrole, s.calls, s.wal_bytes::bigint
 FROM pg_stat_statements s
 WHERE s.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND s.toplevel`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	types := map[string]sqlCount{}
	for rows.Next() {
		var q string
		var worker bool
		var n, wal int64
		if err := rows.Scan(&q, &worker, &n, &wal); err != nil {
			t.Fatal(err)
		}
		label := classifySQL(q, worker)
		if label == "unexpected" {
			t.Fatalf("unexpected workload statement (first token): %s", strings.Fields(q)[0])
		}
		k := types[label]
		k.calls += n
		k.wal += wal
		types[label] = k
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if types["enqueue"].calls != int64(jobs) || types["effect"].calls != int64(jobs) || types["confirmation"].calls != int64(jobs) ||
		types["commit"].calls < 3*int64(jobs) || types["begin"].calls < types["commit"].calls+types["rollback"].calls {
		t.Fatalf("server accounting does not reconcile jobs and transactions: %+v", types)
	}
	var total, walSQL int64
	for name, k := range types {
		if name != "control" && name != "harness_poll" {
			total += k.calls
			walSQL += k.wal
		}
	}
	t.Logf("D4_SERVER jobs=%d pg_cpu_ms=%.3f go_cpu_ms=%.3f pg_cpu_us_per_job=%.1f pg_processes=%d conn_pg_pool=%d clock_ticks_per_s=%d sql_workload=%d sql_per_job=%.3f sql_harness_poll=%d sql_control=%d begins=%d commits=%d rollbacks=%d begin_without_terminal_statement=%d wal_cluster_bytes=%d wal_bytes_per_job=%.1f wal_pgss_workload_bytes=%d",
		jobs, millis(pgCPU), millis(goCPU), float64(pgCPU.Microseconds())/float64(jobs), len(p.pgEnd), p.pool.Stat().TotalConns(), p.pg.ticks, total,
		float64(total)/float64(jobs), types["harness_poll"].calls, types["control"].calls, types["begin"].calls, types["commit"].calls, types["rollback"].calls,
		types["begin"].calls-types["commit"].calls-types["rollback"].calls, p.walBytes, float64(p.walBytes)/float64(jobs), walSQL)
	for _, k := range []string{"enqueue", "claim_poll", "lease_scan", "lease_fence", "effect", "confirmation", "scope", "begin", "commit", "rollback", "harness_poll", "control"} {
		t.Logf("D4_SQL category=%s calls=%d wal_bytes=%d", k, types[k].calls, types[k].wal)
	}
}
