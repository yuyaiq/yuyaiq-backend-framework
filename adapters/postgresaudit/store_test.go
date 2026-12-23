package postgresaudit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

var when = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func labDSN(t testing.TB, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		if os.Getenv("YBF_AUDIT_REQUIRE_LAB") == "1" {
			t.Fatal("isolated PostgreSQL DSN required")
		}
		t.Skip("isolated PostgreSQL lab not configured")
	}
	c, err := pgxpool.ParseConfig(v)
	if err != nil || !((strings.HasPrefix(c.ConnConfig.Host, "/tmp/ybf-audit.")) || (c.ConnConfig.Host == "127.0.0.1" && c.ConnConfig.Port >= 40000)) || len(c.ConnConfig.Fallbacks) > 0 || c.ConnConfig.Database != "ybf_audit_lab" {
		t.Fatal("only dedicated local PostgreSQL laboratory is supported")
	}
	return v
}
func lab(t testing.TB, key string, d time.Duration, writable bool) (*Store, *pgxpool.Pool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := postgres.Open(ctx, labDSN(t, key), 12)
	if err != nil {
		t.Fatal("pool unavailable")
	}
	t.Cleanup(p.Close)
	s, err := New(ctx, p, d, writable)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}
func ctxFor(n int64) context.Context {
	return tenant.WithTrustedScope(context.Background(), tenant.Scope{TenantID: n, CallerID: "worker"})
}
func event(t testing.TB, ctx context.Context, emitter, id, obj string, a audit.Outcome) audit.Event {
	t.Helper()
	r, err := audit.NewRecorder(emitter, audit.Scoped, map[string][]string{"channel": {"job"}})
	if err != nil {
		t.Fatal(err)
	}
	e, err := r.Internal(ctx, audit.Declaration{ID: id, Action: "shipment.accept", ObjectType: "shipment", ObjectID: obj, Outcome: a, OccurredAt: when, Metadata: map[string]string{"channel": "job"}}, "worker")
	if err != nil {
		t.Fatal(err)
	}
	return e
}
func fID(t testing.TB, tail string) string {
	return fmt.Sprintf("%s-%d-%s", strings.ReplaceAll(t.Name(), "/", "."), time.Now().UnixNano(), tail)
}

const writer = "YBF_AUDIT_LAB_WRITER"
const reader = "YBF_AUDIT_LAB_READER"
const admin = "YBF_AUDIT_LAB_ADMIN"

func TestPersistenceEquivalenceAndScope(t *testing.T) {
	s, _ := lab(t, writer, 3*time.Second, true)
	r, _ := lab(t, reader, 3*time.Second, false)
	c := ctxFor(41)
	id := fID(t, "e")
	e := event(t, c, "audit-test", id, "obj-1", audit.Attempt)
	first, err := s.Append(c, e)
	if err != nil || first.Disposition != audit.Confirmed || !first.RecordedAt.After(when) {
		t.Fatal(first, err)
	}
	again, err := s.Append(c, e)
	if err != nil || again.Disposition != audit.Equivalent || !again.RecordedAt.Equal(first.RecordedAt) {
		t.Fatal(again, err)
	}
	got, err := r.Read(c, e.Key())
	wire, _ := e.Canonical()
	if err != nil || !bytes.Equal(wire, got.Canonical) || !got.Receipt.RecordedAt.Equal(first.RecordedAt) {
		t.Fatal(err)
	}
	altered := event(t, c, "audit-test", id, "obj-2", audit.Attempt)
	if rec, err := s.Append(c, altered); err != audit.ErrConflict || rec != (audit.Receipt{}) {
		t.Fatal(rec, err)
	}
	other := ctxFor(42)
	if _, err = r.Read(other, e.Key()); err != audit.ErrScope {
		t.Fatal(err)
	}
	k := e.Key()
	k.Tenant = 42
	if _, err = r.Read(other, k); err != audit.ErrNotFound {
		t.Fatal(err)
	}
	if _, err = s.Append(other, e); err != audit.ErrScope {
		t.Fatal(err)
	}
	for _, sep := range []audit.Event{event(t, other, "audit-test", id, "obj-2", audit.Attempt), event(t, c, "another-emitter", id, "obj-2", audit.Attempt)} {
		x := c
		if sep.Key().Tenant == 42 {
			x = other
		}
		if rec, err := s.Append(x, sep); err != nil || rec.Disposition != audit.Confirmed {
			t.Fatal(rec, err)
		}
	}
}
func TestConcurrentDuplicate(t *testing.T) {
	s, _ := lab(t, writer, 8*time.Second, true)
	ctx := ctxFor(43)
	e := event(t, ctx, "audit-test", fID(t, "c"), "obj-1", audit.Attempt)
	const n = 24
	var wg sync.WaitGroup
	outcomes := make(chan audit.Disposition, n)
	for range n {
		wg.Go(func() {
			r, err := s.Append(ctx, e)
			if err != nil {
				t.Error(err)
			}
			outcomes <- r.Disposition
		})
	}
	wg.Wait()
	close(outcomes)
	count := map[audit.Disposition]int{}
	for v := range outcomes {
		count[v]++
	}
	if count[audit.Confirmed] != 1 || count[audit.Equivalent] != n-1 {
		t.Fatal(count)
	}
}

func TestMandatoryCommitAndRollback(t *testing.T) {
	s, p := lab(t, writer, 3*time.Second, true)
	ctx := ctxFor(44)
	id := fID(t, "tx")
	good := event(t, ctx, "audit-test", id, "obj-1", audit.Completed)
	calls := 0
	mutate := func(ctx context.Context, tx pgx.Tx) error {
		calls++
		_, err := tx.Exec(ctx, "INSERT INTO lab_shipment(id) VALUES ($1)", id)
		return err
	}
	first, err := s.Mandatory(ctx, good, mutate)
	if err != nil || first.Disposition != audit.Confirmed {
		t.Fatal(first, err)
	}
	again, err := s.Mandatory(ctx, good, mutate)
	if err != nil || again.Disposition != audit.Equivalent || calls != 1 {
		t.Fatal(again, err, calls)
	}
	if _, err = s.Append(ctx, good); err != audit.ErrConflict {
		t.Fatal(err)
	}
	var rows int
	if err = p.QueryRow(ctx, "SELECT count(*) FROM lab_shipment WHERE id=$1", id).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("business not committed")
	}
	bad := event(t, ctx, "audit-test", fID(t, "rollback"), "obj-1", audit.Completed)
	// Callback changes a row then fails, so the business row and audit both roll back.
	fail := func(c context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(c, "INSERT INTO lab_shipment(id) VALUES($1)", bad.Key().ID); err != nil {
			t.Fatal("could not reach the business failure")
		}
		return errors.New("synthetic private business detail")
	}
	if rec, err := s.Mandatory(ctx, bad, fail); err != audit.ErrBusiness || rec != (audit.Receipt{}) {
		t.Fatal(rec, err)
	}
	if err = p.QueryRow(ctx, "SELECT count(*) FROM lab_shipment WHERE id=$1", bad.Key().ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("business row escaped rollback")
	}
	if _, err = s.Read(ctx, bad.Key()); err != audit.ErrNotFound {
		t.Fatal(err)
	}
	r, rp := lab(t, reader, 3*time.Second, false)
	bad2 := event(t, ctx, "audit-test", fID(t, "readonly"), "obj-1", audit.Completed)
	readonlyMisconfig := &Store{pool: rp, timeout: r.timeout, writable: true}
	if _, err = readonlyMisconfig.Mandatory(ctx, bad2, mutate); err != audit.ErrUnavailable || calls != 1 {
		t.Fatal(err, calls)
	}
	if _, err = r.Read(ctx, bad2.Key()); err != audit.ErrNotFound {
		t.Fatal(err)
	}
	if _, err = New(ctx, rp, time.Second, true); err != audit.ErrValidation {
		t.Fatal(err)
	}
}
func TestStageNeverImpliesCommit(t *testing.T) {
	s, p := lab(t, writer, 2*time.Second, true)
	ctx := ctxFor(45)
	e := event(t, ctx, "audit-test", fID(t, "stage"), "obj-1", audit.Completed)
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	first, err := s.Stage(ctx, tx, e)
	if err != nil || first.Equivalent {
		t.Fatal(first, err)
	}
	if _, err = s.Read(ctx, e.Key()); err != audit.ErrNotFound {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Read(ctx, e.Key()); err != audit.ErrNotFound {
		t.Fatal(err)
	}
}
func TestPrivilegesAndIntegrity(t *testing.T) {
	s, p := lab(t, writer, 3*time.Second, true)
	ctx := ctxFor(46)
	e := event(t, ctx, "audit-test", fID(t, "integrity"), "obj-1", audit.Attempt)
	if _, err := s.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"UPDATE ybf_audit.evidence SET canonical=canonical", "DELETE FROM ybf_audit.evidence", "TRUNCATE ybf_audit.evidence", "ALTER TABLE ybf_audit.evidence DISABLE ROW LEVEL SECURITY", "UPDATE ybf_audit.version SET version=1"} {
		_, err := p.Exec(ctx, q)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatal("missing least-privilege restriction")
		}
	}
	var n int
	if err := p.QueryRow(ctx, "SELECT count(*) FROM ybf_audit.evidence").Scan(&n); err != nil || n != 0 {
		t.Fatal("RLS did not deny unscoped access")
	}
	conf, err := pgxpool.ParseConfig(labDSN(t, admin))
	if err != nil {
		t.Fatal("invalid admin config")
	}
	ap, err := pgxpool.NewWithConfig(ctx, conf)
	if err != nil {
		t.Fatal("isolated admin unavailable")
	}
	defer ap.Close()
	if _, err = New(ctx, ap, time.Second, true); err != audit.ErrValidation {
		t.Fatal(err)
	}
	_, err = ap.Exec(ctx, "UPDATE ybf_audit.evidence SET canonical=convert_to('synthetic integrity fixture','utf8') WHERE tenant=$1 AND emitter=$2 AND event_id=$3", e.Key().Tenant, e.Key().Emitter, e.Key().ID)
	if err != nil {
		t.Fatal("could not prepare integrity fixture")
	}
	if _, err = s.Read(ctx, e.Key()); err != audit.ErrIntegrity {
		t.Fatal(err)
	}
	if _, err = s.Append(ctx, e); err != audit.ErrIntegrity {
		t.Fatal(err)
	}
}
func TestTimeoutAndCancellation(t *testing.T) {
	s, p := lab(t, writer, 140*time.Millisecond, true)
	ctx := ctxFor(47)
	e := event(t, ctx, "audit-test", fID(t, "timeout"), "obj-1", audit.Attempt)
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = s.Stage(ctx, tx, e); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if r, err := s.Append(ctx, e); err != context.DeadlineExceeded || r != (audit.Receipt{}) || time.Since(now) > time.Second {
		t.Fatal(r, err, time.Since(now))
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.Append(c, e); err != context.Canceled {
		t.Fatal(err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Append(ctx, e); err != nil {
		t.Fatal(err)
	}
}

type tracer struct{ flag *atomic.Bool }

func (f tracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(d.SQL, "commit") {
		f.flag.Store(true)
	}
	return ctx
}
func (tracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type ackDrop struct {
	net.Conn
	flag *atomic.Bool
}

func (c ackDrop) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if bytes.Contains(b[:n], []byte("COMMIT\x00")) && c.flag.CompareAndSwap(true, false) {
		_ = c.Conn.Close()
		return 0, errors.New("synthetic missing commit reply")
	}
	return n, err
}
func TestUnknownCommitReconciles(t *testing.T) {
	s, _ := lab(t, writer, 3*time.Second, true)
	for _, atomicOperation := range []bool{false, true} {
		t.Run(fmt.Sprint(atomicOperation), func(t *testing.T) {
			ctx := ctxFor(48)
			cfg, err := pgxpool.ParseConfig(labDSN(t, writer))
			if err != nil {
				t.Fatal("config")
			}
			flag := new(atomic.Bool)
			cfg.ConnConfig.Tracer = tracer{flag}
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return ackDrop{c, flag}, nil
			}
			p, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal("pool")
			}
			defer p.Close()
			unclear, err := New(ctx, p, time.Second, true)
			if err != nil {
				t.Fatal(err)
			}
			id := fID(t, "unknown")
			e := event(t, ctx, "audit-test", id, "obj-1", audit.Completed)
			calls := 0
			apply := func(c context.Context, tx pgx.Tx) error {
				calls++
				_, err := tx.Exec(c, "INSERT INTO lab_shipment(id) VALUES ($1)", id)
				return err
			}
			goWith := func(s *Store) (audit.Receipt, error) {
				if atomicOperation {
					return s.Mandatory(ctx, e, apply)
				}
				return s.Append(ctx, e)
			}
			if r, err := goWith(unclear); err != audit.ErrUncertain || r != (audit.Receipt{}) {
				t.Fatal(r, err)
			}
			if r, err := goWith(s); err != nil || r.Disposition != audit.Equivalent {
				t.Fatal(r, err)
			}
			if atomicOperation && calls != 1 {
				t.Fatal(calls)
			}
		})
	}
}
