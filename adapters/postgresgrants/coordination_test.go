package postgresgrants

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

// Only the REF-D15 build-tagged test installs an observer. Normal test
// binaries and production modules do not link the OpenTelemetry adapter.
var c3Observe = func(_ *testing.T, ctx context.Context) (context.Context, func(bool)) {
	return ctx, func(bool) {}
}

// Subprocess opt-in is private to this test. The existing lab rejects any
// non-loopback database. No raw secret, row or backend error reaches output.
func TestCoordinationConsumer(t *testing.T) {
	if os.Getenv("YBF_C3_CHILD") != "1" {
		return
	}
	ctx := context.Background()
	p := labPool(t, writer)
	tenantID, e := strconv.ParseInt(os.Getenv("YBF_C3_TENANT"), 10, 64)
	if e != nil {
		t.Fatal("fixture tenant")
	}
	ctx = scope(tenantID, os.Getenv("YBF_C3_CALLER"))
	key := baseKey(os.Getenv("YBF_C3_GRANT"))
	key.Tenant, key.Principal = os.Getenv("YBF_C3_TARGET_TENANT"), os.Getenv("YBF_C3_TARGET_PRINCIPAL")
	material, e := os.ReadFile(os.Getenv("YBF_C3_KEYFILE"))
	if e != nil {
		t.Fatal("synthetic key unavailable")
	}
	defer clear(material)
	f := compose(t, os.Getenv("YBF_C3_ORIGIN"), os.Getenv("YBF_C3_CA"), material, os.Getenv("YBF_C3_CLIENT"), "fixture-policy")
	verify := func(ctx context.Context, snap custody.Snapshot) (bool, error) {
		b, e := os.ReadFile(os.Getenv("YBF_C3_WITNESS"))
		if e != nil {
			return false, e
		}
		sum := snap.Digest()
		return ctx.Err() == nil && strings.TrimSpace(string(b)) == hex.EncodeToString(sum[:]), nil
	}
	authorize := allow
	if os.Getenv("YBF_C3_WRONG_RESOURCE") == "1" {
		authorize = func(context.Context, oauth.GrantKey) (string, error) {
			return "https://resources.fixture.example/other", nil
		}
	}
	s, err := New(ctx, p, f.codec, authorize, verify, 3*time.Second)
	if err != nil {
		t.Fatal("consumer configuration")
	}
	id := lifecycle.MutationID(os.Getenv("YBF_C3_ID"))
	var ok bool
	ctx, finish := c3Observe(t, ctx)
	switch os.Getenv("YBF_C3_ACTION") {
	case "refresh":
		at, err := s.Refresh(ctx, key, id, []string{"read"})
		if err == nil {
			ok = !at.Empty()
		} else if !at.Empty() {
			t.Fatal("credential released on failure")
		}
	case "fence", "invalidate", "fence-stale":
		r, err := s.Load(ctx, key)
		if err == nil {
			g := r.Grant.Guard()
			switch os.Getenv("YBF_C3_ACTION") {
			case "fence":
				result, err := s.FenceInterrupted(ctx, key, g, id)
				ok = result == lifecycle.WriteCommitted && err == nil
			case "fence-stale":
				g.Version--
				result, err := s.FenceInterrupted(ctx, key, g, id)
				ok = result == lifecycle.WriteRejected && errors.Is(err, lifecycle.ErrConflict)
			case "invalidate":
				next, adv := r.Grant.Advance(lifecycle.Change{Expected: g, Event: lifecycle.Invalidate}, time.Now())
				if adv == nil {
					out, err := s.CompareAndSwap(ctx, key, id, g, lifecycle.Record{Grant: next})
					ok = err == nil && out == lifecycle.WriteCommitted
				}
			}
		}
	case "reconcile":
		o, e := s.Reconcile(ctx, key, id)
		ok = o == lifecycle.WriteCommitted && e == nil
	default:
		t.Fatal("fixture action")
	}
	finish(ok)
	fmt.Printf("C3_RESULT=%t\n", ok) // Boolean only, independent of fixture values.
}

type mpLab struct {
	t         *testing.T
	poolStore *Store
	f         ignition
	ctx       context.Context
	key       oauth.GrantKey
	w         *witness
	witness   string
	keyfile   string
	originCA  string
	rtCanary  string
}

func c3Fixture(t *testing.T, refresh http.HandlerFunc) *mpLab {
	t.Helper()
	dir := t.TempDir()
	key := syntheticKey(t)
	defer clear(key)
	ca := filepath.Join(dir, "ca.pem")
	f, rt, _ := startRenewalProvider(t, ca, key, refresh)
	s, w, ctx, k, _ := seedRefresh(t, labPool(t, writer), f)
	l := &mpLab{t: t, poolStore: s, f: f, ctx: ctx, key: k, w: w, witness: filepath.Join(dir, "expected"), keyfile: filepath.Join(dir, "key"), originCA: ca, rtCanary: rt}
	if os.WriteFile(l.keyfile, key, 0600) != nil {
		t.Fatal("synthetic key fixture")
	}
	l.admit(s, ctx, k)
	return l
}

// Supervisor-controlled exact attestations, kept outside the store. Tests
// explicitly decide whether to update the witness; it never trusts a read
// made by the consumer or auto-promotes the current row.
func (l *mpLab) admit(s *Store, ctx context.Context, k oauth.GrantKey) row {
	l.t.Helper()
	r, err := s.read(ctx, mustTarget(l.t, s, ctx, k))
	if err != nil {
		l.t.Fatal("fixture row missing")
	}
	sum := custody.Describe(k, r.cp, r.rawEnvelope).Digest()
	tmp := l.witness + ".new"
	if os.WriteFile(tmp, []byte(hex.EncodeToString(sum[:])), 0600) != nil || os.Rename(tmp, l.witness) != nil {
		l.t.Fatal("fixture attestation update")
	}
	l.w.mu.Lock()
	l.w.admitted[k] = sum
	l.w.mu.Unlock()
	return r
}
func mustTarget(t *testing.T, s *Store, ctx context.Context, k oauth.GrantKey) target {
	t.Helper()
	out, e := s.scope(ctx, k)
	if e != nil {
		t.Fatal("fixture authorization")
	}
	return out
}

type c3Process struct {
	cmd    *exec.Cmd
	out    bytes.Buffer
	cancel context.CancelFunc
	done   chan error
}

func (l *mpLab) startFor(action, id, tenantID, caller string, key oauth.GrantKey, client string, extra ...string) *c3Process {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	p := &c3Process{cancel: cancel, done: make(chan error, 1)}
	p.cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCoordinationConsumer$", "-test.count=1")
	p.cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0")
	fixtureEnv := [][2]string{
		{"YBF_C3_CHILD", "1"}, {"YBF_C3_ACTION", action},
		{"YBF_C3_ORIGIN", l.f.origin}, {"YBF_C3_CA", l.originCA}, {"YBF_C3_KEYFILE", l.keyfile},
		{"YBF_C3_WITNESS", l.witness}, {"YBF_C3_TENANT", tenantID}, {"YBF_C3_CALLER", caller},
		{"YBF_C3_TARGET_TENANT", key.Tenant}, {"YBF_C3_TARGET_PRINCIPAL", key.Principal},
		{"YBF_C3_GRANT", key.GrantID}, {"YBF_C3_CLIENT", client}, {"YBF_C3_ID", id},
	}
	for _, entry := range fixtureEnv {
		p.cmd.Env = append(p.cmd.Env, entry[0]+"="+entry[1])
	}
	p.cmd.Env = append(p.cmd.Env, extra...)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	if e := p.cmd.Start(); e != nil {
		cancel()
		l.t.Fatal("start isolated process")
	}
	go func() { p.done <- p.cmd.Wait(); close(p.done); cancel() }()
	l.t.Cleanup(func() { cancel(); <-p.done })
	return p
}

func (l *mpLab) start(action, id string) *c3Process {
	return l.startFor(action, id, l.key.Tenant, l.key.Principal, l.key, "synthetic-client")
}
func (l *mpLab) result(p *c3Process, want bool) {
	l.t.Helper()
	if e := <-p.done; e != nil {
		l.t.Fatal("isolated process failed")
	}
	b := p.out.Bytes()
	if !bytes.Contains(b, []byte(fmt.Sprintf("C3_RESULT=%t", want))) || bytes.Contains(b, []byte(l.rtCanary)) ||
		bytes.Contains(b, []byte("isolated-synthetic-client-material")) || bytes.Contains(b, []byte("synthetic-at")) {
		l.t.Fatal("unexpected or sensitive process output")
	}
}
func awaitC3(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatal("fixture did not reach barrier")
	}
}

func TestCoordinationMultiprocess(t *testing.T) {
	labDSN(t, writer)
	t.Run("contended-atomic-successor", func(t *testing.T) {
		in, release := make(chan struct{}), make(chan struct{}, 1)
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(in)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
			syntheticRefreshReply(w, "synthetic-c3-successor")
		})
		initial := l.admit(l.poolStore, l.ctx, l.key)
		owner := l.start("refresh", "owner")
		awaitC3(t, in)
		l.result(l.start("refresh", "contender"), false)
		release <- struct{}{}
		l.result(owner, true)
		r := l.admit(l.poolStore, l.ctx, l.key)
		if calls.Load() != 1 || r.cp.State != lifecycle.Active || r.cp.Guard.Generation != 2 {
			t.Fatal("single committed generation not established")
		}
		l.result(l.start("reconcile", "owner"), true)
		l.result(l.start("reconcile", "contender"), false)
		// A generation-1 proposal captured before the race cannot overwrite
		// the committed generation-2 row, even if its old bytes are genuine.
		target := mustTarget(t, l.poolStore, l.ctx, l.key)
		current, e := l.poolStore.Load(l.ctx, l.key)
		if e != nil {
			t.Fatal("committed generation not recoverable")
		}
		if _, e = l.poolStore.recordTransition(l.ctx, target, initial, current.Grant, initial.rawEnvelope, "stale-generation", ""); !errors.Is(e, lifecycle.ErrConflict) {
			t.Fatal("stale generation replaced or rewrote committed row")
		}
	})
	t.Run("confirmed-invalidation-fences-late-owner", func(t *testing.T) {
		in, release := make(chan struct{}), make(chan struct{}, 1)
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(in)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
			syntheticRefreshReply(w, "synthetic-c3-late")
		})
		owner := l.start("refresh", "owner")
		awaitC3(t, in)
		r := l.admit(l.poolStore, l.ctx, l.key)
		if r.cp.State != lifecycle.DispatchArmed {
			t.Fatal("no durable arm observed")
		}
		l.result(l.start("fence-stale", "stale"), true)
		l.result(l.start("invalidate", "confirmed-invalidate"), true)
		r = l.admit(l.poolStore, l.ctx, l.key)
		l.result(l.start("reconcile", "confirmed-invalidate"), true)
		release <- struct{}{}
		l.result(owner, false)
		l.result(l.start("refresh", "after-invalidation"), false)
		if r.cp.State != lifecycle.Disabled || !r.cp.Indeterminate || len(r.rawEnvelope) != 0 || calls.Load() != 1 {
			t.Fatal("confirmed invalidation was not authoritative")
		}
	})
	t.Run("process-killed-after-dispatch", func(t *testing.T) {
		in := make(chan struct{})
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(in)
			}
			<-r.Context().Done()
		})
		owner := l.start("refresh", "killed")
		awaitC3(t, in)
		if owner.cmd.Process.Kill() != nil || <-owner.done == nil {
			t.Fatal("fixture process was not terminated")
		}
		l.result(l.start("refresh", "replacement-before-witness"), false)
		l.result(l.start("fence", "without-continuity"), false)
		r := l.admit(l.poolStore, l.ctx, l.key)
		if r.cp.State != lifecycle.DispatchArmed {
			t.Fatal("lost owner did not leave durable arm")
		}
		l.result(l.start("fence", "quarantine"), true)
		r = l.admit(l.poolStore, l.ctx, l.key)
		l.result(l.start("reconcile", "quarantine"), true)
		l.result(l.start("reconcile", "killed"), false)
		l.result(l.start("refresh", "replacement-after-witness"), false)
		if r.cp.State != lifecycle.Quarantined || !r.cp.Indeterminate || len(r.rawEnvelope) != 0 || calls.Load() != 1 {
			t.Fatal("uncertainty was not preserved")
		}
	})
	t.Run("provider-response-lost", func(t *testing.T) {
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1) // Remote effect was observed; no usable reply follows.
			c, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = c.Close()
			}
		})
		l.result(l.start("refresh", "lost-response"), false)
		r := l.admit(l.poolStore, l.ctx, l.key)
		l.result(l.start("refresh", "no-replay"), false)
		l.result(l.start("reconcile", "lost-response"), false)
		if r.cp.State != lifecycle.Quarantined || !r.cp.Indeterminate || r.cp.Guard.Attempt != "lost-response" || calls.Load() != 1 {
			t.Fatal("response loss did not preserve uncertainty")
		}
	})
	t.Run("contextual-denials-and-sanitized-output", func(t *testing.T) {
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); syntheticRefreshReply(w, "") })
		l.result(l.startFor("refresh", "wrong-tenant", "12", l.key.Principal, l.key, "synthetic-client"), false)
		l.result(l.startFor("refresh", "wrong-user", l.key.Tenant, "subject-b", l.key, "synthetic-client"), false)
		l.result(l.startFor("refresh", "wrong-client", l.key.Tenant, l.key.Principal, l.key, "another-client"), false)
		if calls.Load() != 0 {
			t.Fatal("context denial reached OAuth")
		}
		l.result(l.start("refresh", "right-context"), true)
		if calls.Load() != 1 {
			t.Fatal("authorized context did not dispatch")
		}
	})

	t.Run("same-grant-id-under-distinct-contexts", func(t *testing.T) {
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); syntheticRefreshReply(w, "") })
		l.result(l.startFor("refresh", "wrong-audience", l.key.Tenant, l.key.Principal, l.key, "synthetic-client", "YBF_C3_WRONG_RESOURCE=1"), false)
		type scopedFixture struct {
			key    oauth.GrantKey
			ctx    context.Context
			client string
		}
		otherTenant := l.key
		otherTenant.Tenant = "12"
		otherPrincipal := l.key
		otherPrincipal.Principal = "subject-b"
		contexts := []scopedFixture{
			{otherTenant, scope(12, l.key.Principal), "other-client"},
			{otherPrincipal, scope(11, "subject-b"), "synthetic-client"},
		}
		for i, tc := range contexts {
			keyBytes, e := os.ReadFile(l.keyfile)
			if e != nil {
				t.Fatal("read synthetic material")
			}
			f := compose(t, l.f.origin, l.originCA, keyBytes, tc.client, "fixture-policy")
			clear(keyBytes)
			rec := acquire(t, tc.ctx, f, tc.key, time.Now().Add(time.Hour).UTC())
			scoped := store(t, l.poolStore.pool, f.codec, allow, l.w.verify)
			if o, err := scoped.Insert(tc.ctx, tc.key, "separate-seed", rec); err != nil || o != lifecycle.WriteCommitted {
				t.Fatal("isolated context seed")
			}
			l.admit(l.poolStore, tc.ctx, tc.key)
			l.result(l.start("refresh", fmt.Sprintf("mismatch-witness-%d", i)), false)
			l.result(l.startFor("refresh", fmt.Sprintf("isolated-owner-%d", i), tc.key.Tenant, tc.key.Principal, tc.key, tc.client), true)
			r := l.admit(l.poolStore, tc.ctx, tc.key)
			if r.cp.Guard.Generation != 2 {
				t.Fatal("isolated generation not committed")
			}
		}
		initial, e := l.poolStore.read(l.ctx, mustTarget(t, l.poolStore, l.ctx, l.key))
		if e != nil || initial.cp.Guard.Generation != 1 || calls.Load() != 2 {
			t.Fatal("independent identities did not isolate state")
		}
	})

	t.Run("independent-issuers", func(t *testing.T) {
		var one, two atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) { one.Add(1); syntheticRefreshReply(w, "") })
		keyBytes, e := os.ReadFile(l.keyfile)
		if e != nil {
			t.Fatal("read synthetic key")
		}
		defer clear(keyBytes)
		ca := filepath.Join(t.TempDir(), "other-ca.pem")
		f, _, _ := startRenewalProvider(t, ca, keyBytes, func(w http.ResponseWriter, _ *http.Request) { two.Add(1); syntheticRefreshReply(w, "") })
		other := l.key
		other.GrantID += "-other-issuer"
		s := store(t, l.poolStore.pool, f.codec, allow, l.w.verify)
		rec := acquire(t, l.ctx, f, other, time.Now().Add(time.Hour).UTC())
		if o, e := s.Insert(l.ctx, other, "setup-issuer", rec); o != lifecycle.WriteCommitted || e != nil {
			t.Fatal("other issuer seed")
		}
		l.result(l.startFor("refresh", "bad-issuer", l.key.Tenant, l.key.Principal, l.key, "synthetic-client", "YBF_C3_ORIGIN="+f.origin, "YBF_C3_CA="+ca), false)
		l.admit(s, l.ctx, other)
		l.result(l.startFor("refresh", "second-issuer", other.Tenant, other.Principal, other, "synthetic-client", "YBF_C3_ORIGIN="+f.origin, "YBF_C3_CA="+ca), true)
		l.admit(l.poolStore, l.ctx, l.key)
		l.result(l.start("refresh", "first-issuer"), true)
		if one.Load() != 1 || two.Load() != 1 {
			t.Fatal("authority crossed issuers")
		}
	})
	t.Run("successor-storage-timeout", func(t *testing.T) {
		in, release := make(chan struct{}), make(chan struct{}, 1)
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(in)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}
			syntheticRefreshReply(w, "synthetic-storage-successor")
		})
		owner := l.start("refresh", "store-timeout")
		awaitC3(t, in)
		ctx, cancel := context.WithTimeout(l.ctx, 5*time.Second)
		defer cancel()
		target := mustTarget(t, l.poolStore, ctx, l.key)
		tx, e := l.poolStore.pool.Begin(ctx)
		if e != nil {
			t.Fatal("fixture storage lock")
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if e = target.bind(ctx, tx); e != nil {
			t.Fatal("fixture lock scope")
		}
		var locked int
		if e = tx.QueryRow(ctx, "SELECT 1 FROM ybf_grants.grant_state"+where+" FOR UPDATE", target.args()...).Scan(&locked); e != nil || locked != 1 {
			t.Fatal("fixture did not hold successor write")
		}
		release <- struct{}{}
		l.result(owner, false)
		if e = tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			t.Fatal("fixture lock cleanup")
		}
		r := l.admit(l.poolStore, l.ctx, l.key)
		l.result(l.start("reconcile", "store-timeout"), false)
		l.result(l.start("refresh", "after-failed-commit"), false)
		if r.cp.State != lifecycle.DispatchArmed || r.cp.Guard.Generation != 1 || calls.Load() != 1 {
			t.Fatal("storage failure did not preserve fence")
		}
	})
	t.Run("backup-and-least-privilege", func(t *testing.T) {
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) { syntheticRefreshReply(w, "") })
		l.result(l.start("refresh", "backup-context"), true)
		l.admit(l.poolStore, l.ctx, l.key)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		dump, e := exec.CommandContext(ctx, "pg_dump", "--no-password", "--schema=ybf_grants", "--data-only", "--dbname="+labDSN(t, migrator)).Output()
		if e != nil || !bytes.Contains(dump, []byte("COPY ybf_grants.grant_state")) {
			t.Fatal("isolated backup fixture did not capture rows")
		}
		key, e := os.ReadFile(l.keyfile)
		if e != nil {
			t.Fatal("isolated key fixture")
		}
		defer clear(key)
		for _, disallowed := range [][]byte{key, []byte(l.rtCanary), []byte("synthetic-at"), []byte("isolated-synthetic-client-material")} {
			if bytes.Contains(dump, disallowed) || bytes.Contains(dump, []byte(hex.EncodeToString(disallowed))) {
				t.Fatal("sensitive material in logical backup")
			}
		}
		var count int
		p := l.poolStore.pool
		if e := p.QueryRow(ctx, "SELECT count(*) FROM ybf_grants.grant_state").Scan(&count); e != nil || count != 0 {
			t.Fatal("unscoped runtime reads not confined")
		}
		var bypass, admin bool
		if e := p.QueryRow(ctx, "SELECT rolbypassrls, rolsuper FROM pg_roles WHERE rolname=current_user").Scan(&bypass, &admin); e != nil || bypass || admin {
			t.Fatal("unexpected runtime privilege")
		}
	})
	t.Run("prepared-recovery-fences-earlier-guard", func(t *testing.T) {
		var calls atomic.Int32
		l := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); syntheticRefreshReply(w, "") })
		s, ctx, k := l.poolStore, l.ctx, l.key
		initial := l.admit(s, ctx, k)
		rec, e := s.Load(ctx, k)
		if e != nil {
			t.Fatal("prepare fixture load")
		}
		prepared, e := rec.Grant.Advance(lifecycle.Change{Expected: initial.cp.Guard, Event: lifecycle.Prepare, Attempt: "interrupted-prepared"}, time.Now())
		if e != nil {
			t.Fatal("prepare fixture transition")
		}
		target := mustTarget(t, s, ctx, k)
		old, e := s.recordTransition(ctx, target, initial, prepared, initial.rawEnvelope, "preparation-fixture", "")
		if e != nil {
			t.Fatal("prepare fixture persistence")
		}
		l.admit(s, ctx, k)
		l.result(l.start("fence", "cancel-prepared"), true)
		armed, e := prepared.Advance(lifecycle.Change{Expected: old.cp.Guard, Event: lifecycle.ArmDispatch}, time.Now())
		if e != nil {
			t.Fatal("prepare fixture arm")
		}
		if _, e = s.recordTransition(ctx, target, old, armed, old.rawEnvelope, "stale-arm-fixture", ""); !errors.Is(e, lifecycle.ErrConflict) {
			t.Fatal("earlier guard could still arm")
		}
		after := l.admit(s, ctx, k)
		if after.cp.Guard.Fence <= old.cp.Guard.Fence || after.cp.State != lifecycle.Active || after.cp.Guard.Generation != initial.cp.Guard.Generation || calls.Load() != 0 {
			t.Fatal("prepared-only recovery changed remote or generation")
		}
		l.result(l.start("reconcile", "cancel-prepared"), true)
		l.result(l.start("refresh", "fresh-explicit-attempt"), true)
	})
}
