package postgresgrants

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

func syntheticRefreshReply(w http.ResponseWriter, rotated string) {
	w.Header().Set("Content-Type", "application/json")
	b := map[string]any{"access_token": "ephemeral-fixture", "token_type": "Bearer", "scope": "read", "expires_in": 30}
	if rotated != "" {
		b["refresh_token"] = rotated
	}
	_ = json.NewEncoder(w).Encode(b)
}
func seedRefresh(t *testing.T, pool *pgxpool.Pool, f ignition) (*Store, *witness, context.Context, oauth.GrantKey, lifecycle.Record) {
	t.Helper()
	ctx := scope(11, "subject-a")
	k := baseKey(randomToken(t))
	w := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	s := store(t, pool, f.codec, allow, w.verify)
	initial := acquire(t, ctx, f, k, time.Now().Add(time.Hour))
	n, e := s.Insert(ctx, k, "registration", initial)
	assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
	w.allow(k, initial)
	return s, w, ctx, k, initial
}
func attestFixture(t *testing.T, s *Store, w *witness, ctx context.Context, k oauth.GrantKey) row {
	t.Helper()
	r, e := s.read(ctx, target{k, 11, resource})
	if e != nil {
		t.Fatal(e)
	}
	// Test harness alone acts as independent witness; no analogous automatic
	// trust of the stored row exists in the production adapter.
	w.mu.Lock()
	w.admitted[k] = custody.Describe(k, r.cp, r.rawEnvelope).Digest()
	w.mu.Unlock()
	return r
}
func TestCausalRotationAndValidOmission(t *testing.T) {
	for _, rotate := range []bool{true, false} {
		name := "omission"
		if rotate {
			name = "rotation"
		}
		t.Run(name, func(t *testing.T) {
			pg := labPool(t, writer)
			aesKey := syntheticKey(t)
			defer clear(aesKey)
			var seen atomic.Int64
			var s *Store
			var ctx context.Context
			var k oauth.GrantKey
			var source string
			newRT := randomToken(t)
			f, oldRT, _ := startRenewalProvider(t, filepath.Join(t.TempDir(), "ca.pem"), aesKey, func(w http.ResponseWriter, r *http.Request) {
				count := seen.Add(1)
				id := "attempt1"
				if count == 2 {
					id = "attempt2"
				}
				stored, e := s.read(ctx, target{k, 11, resource})
				if e != nil || stored.cp.State != lifecycle.DispatchArmed || stored.cp.Guard.Attempt != id || stored.cp.Guard.Generation != uint64(count) {
					t.Error("wire dispatch was not the exact durable armed attempt")
				}
				want := source
				if count > 1 && rotate {
					want = newRT
				}
				if r.Form.Get("refresh_token") != want {
					t.Error("retrieved the wrong generation credential")
				}
				if rotate && count == 1 {
					syntheticRefreshReply(w, newRT)
				} else {
					syntheticRefreshReply(w, "")
				}
			})
			source = oldRT
			var w *witness
			s, w, ctx, k, _ = seedRefresh(t, pg, f)
			at, e := s.Refresh(ctx, k, "attempt1", nil)
			if e != nil || at.Empty() {
				t.Fatal("first refresh did not confirm", e)
			}
			current := attestFixture(t, s, w, ctx, k)
			if current.cp.State != lifecycle.Active || current.cp.Guard.Generation != 2 {
				t.Fatal("successor not persisted")
			}
			if at, e := s.Refresh(ctx, k, "attempt1", nil); !at.Empty() || e != lifecycle.ErrConflict || seen.Load() != 1 {
				t.Fatal("duplicate attempt dispatched", e)
			}
			got, e := s.Reconcile(ctx, k, "attempt1")
			assertOutcome(t, got, lifecycle.WriteCommitted, e, nil)
			at, e = s.Refresh(ctx, k, "attempt2", nil)
			if e != nil || at.Empty() || seen.Load() != 2 {
				t.Fatal("successor not usable in new authorized attempt", e)
			}
			current = attestFixture(t, s, w, ctx, k)
			if current.cp.Guard.Generation != 3 {
				t.Fatal("second generation omitted")
			}
			for _, canary := range []string{oldRT, newRT, "ephemeral-fixture"} {
				if strings.Contains(string(current.rawCP), canary) || strings.Contains(string(current.rawEnvelope), canary) {
					t.Fatal("plaintext escaped")
				}
			}
		})
	}
}
func TestAmbiguousProviderIsNotOmission(t *testing.T) {
	for _, mode := range []string{"truncated", "empty_replacement", "expiry_unknown", "negative"} {
		t.Run(mode, func(t *testing.T) {
			pool := labPool(t, writer)
			key := syntheticKey(t)
			defer clear(key)
			var wire atomic.Int64
			f, _, _ := startRenewalProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key, func(w http.ResponseWriter, r *http.Request) {
				wire.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch mode {
				case "truncated":
					w.Header().Set("Content-Length", "200")
					_, _ = io.WriteString(w, `{"access_token":"fixture"`)
				case "empty_replacement":
					_, _ = io.WriteString(w, `{"access_token":"fixture","token_type":"Bearer","expires_in":30,"refresh_token":""}`)
				case "expiry_unknown":
					_, _ = io.WriteString(w, `{"access_token":"fixture","token_type":"Bearer"}`)
				case "negative":
					w.WriteHeader(400)
					_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"synthetic-provider-detail"}`)
				}
			})
			s, w, ctx, k, _ := seedRefresh(t, pool, f)
			at, e := s.Refresh(ctx, k, "bad-result", nil)
			if !at.Empty() || e == nil || strings.Contains(e.Error(), "synthetic-provider-detail") {
				t.Fatal("bad response accepted or exposed")
			}
			state := attestFixture(t, s, w, ctx, k)
			want := lifecycle.Quarantined
			if mode == "negative" {
				want = lifecycle.ReauthorizationRequired
			}
			if state.cp.State != want || state.cp.Guard.Generation != 1 || len(state.rawEnvelope) != 0 {
				t.Fatal("bad response fabricated a successor")
			}
			at, e = s.Refresh(ctx, k, "must-not-replay", nil)
			if !at.Empty() || e != lifecycle.ErrReauthorize || wire.Load() != 1 {
				t.Fatal("bad state redispatched", e)
			}
		})
	}
}

func TestRefreshRejectsMismatchAndLateResult(t *testing.T) {
	pool := labPool(t, writer)
	key := syntheticKey(t)
	defer clear(key)
	var wire atomic.Int64
	ready := make(chan struct{})
	resume := make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	f, _, _ := startRenewalProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key, func(w http.ResponseWriter, r *http.Request) {
		wire.Add(1)
		close(ready)
		select {
		case <-resume:
		case <-r.Context().Done():
			return
		}
		syntheticRefreshReply(w, "")
	})
	s, w, ctx, k, initial := seedRefresh(t, pool, f)
	no := store(t, pool, f.codec, allow, nil)
	at, e := no.Refresh(ctx, k, "no-witness", nil)
	if !at.Empty() || e != lifecycle.ErrReauthorize || wire.Load() != 0 {
		t.Fatal("continuity bypass", e)
	}
	at, e = s.Refresh(scope(22, "subject-a"), k, "tenant-mismatch", nil)
	if !at.Empty() || e != lifecycle.ErrUnauthorized || wire.Load() != 0 {
		t.Fatal("tenant gate bypass", e)
	}
	done := make(chan error, 1)
	go func() {
		at, e := s.Refresh(ctx, k, "owner", nil)
		if !at.Empty() {
			done <- errors.New("AT released for stale attempt")
			return
		}
		done <- e
	}()
	select {
	case <-ready:
	case e := <-done:
		t.Fatal("owner stopped early", e)
	case <-time.After(3 * time.Second):
		t.Fatal("wire not observed")
	}
	at, e = s.Refresh(ctx, k, "other-attempt", nil)
	if !at.Empty() || e != lifecycle.ErrReauthorize || wire.Load() != 1 {
		t.Fatal("one owned attempt must dispatch", e)
	}
	invalidateWitness := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	ar := attestFixture(t, s, invalidateWitness, ctx, k)
	invalidator := store(t, pool, f.codec, allow, invalidateWitness.verify)
	if ar.cp.Guard.Attempt != "owner" {
		t.Fatal("wrong stored attempt")
	}
	r, e := invalidator.Load(ctx, k)
	if e != nil {
		t.Fatal(e)
	}
	disabled, e := r.Grant.Advance(lifecycle.Change{Expected: ar.cp.Guard, Event: lifecycle.Invalidate}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	n, e := invalidator.CompareAndSwap(ctx, k, "stale-cas", initial.Grant.Guard(), lifecycle.Record{Grant: disabled})
	assertOutcome(t, n, lifecycle.WriteRejected, e, lifecycle.ErrConflict)
	n, e = invalidator.CompareAndSwap(ctx, k, "invalidate", ar.cp.Guard, lifecycle.Record{Grant: disabled})
	assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
	close(resume)
	select {
	case e := <-done:
		if e != lifecycle.ErrConflict {
			t.Fatal("stale successor must not commit", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("owner did not complete")
	}
	latest := attestFixture(t, s, w, ctx, k)
	if latest.cp.State != lifecycle.Disabled || latest.cp.Guard.Generation != 1 || wire.Load() != 1 {
		t.Fatal("invalidation overwritten")
	}
}

type traceNthCommit struct {
	n      atomic.Int64
	dropAt int64
	flag   *atomic.Bool
}

func (t *traceNthCommit) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(d.SQL, "commit") && t.n.Add(1) == t.dropAt {
		t.flag.Store(true)
	}
	return ctx
}
func (*traceNthCommit) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func TestRefreshCommitUncertaintyKeepsATPrivate(t *testing.T) {
	for _, step := range []struct {
		name            string
		interrupt, wire int64
	}{{"arming_ack_lost", 3, 0}, {"successor_ack_lost", 5, 1}} {
		t.Run(step.name, func(t *testing.T) {
			stable := labPool(t, writer)
			key := syntheticKey(t)
			defer clear(key)
			var wire atomic.Int64
			f, _, _ := startRenewalProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key, func(w http.ResponseWriter, r *http.Request) { wire.Add(1); syntheticRefreshReply(w, "") })
			s, w, ctx, k, _ := seedRefresh(t, stable, f)
			cfg, e := pgxpool.ParseConfig(labDSN(t, writer))
			if e != nil {
				t.Fatal("config")
			}
			flag := new(atomic.Bool)
			cfg.ConnConfig.Tracer = &traceNthCommit{dropAt: step.interrupt, flag: flag}
			cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, e := (&net.Dialer{}).DialContext(ctx, network, addr)
				if e != nil {
					return nil, e
				}
				return dropReply{c, flag}, nil
			}
			interrupted, e := pgxpool.NewWithConfig(ctx, cfg)
			if e != nil {
				t.Fatal("pool")
			}
			defer interrupted.Close()
			attempt := store(t, interrupted, f.codec, allow, w.verify)
			at, e := attempt.Refresh(ctx, k, "logical-attempt", nil)
			if !at.Empty() || e != lifecycle.ErrUncertain || wire.Load() != step.wire {
				t.Fatal("uncertainty bypass or wrong dispatch count", e, wire.Load())
			}
			if step.wire == 0 {
				ar := attestFixture(t, s, w, ctx, k)
				if ar.cp.State != lifecycle.DispatchArmed {
					t.Fatal("wrong state")
				}
				at, e = s.Refresh(ctx, k, "replacement-id", nil)
				if !at.Empty() || e != lifecycle.ErrReauthorize || wire.Load() != 0 {
					t.Fatal("uncertain arm was replayed", e)
				}
			} else {
				n, e := s.Reconcile(ctx, k, "logical-attempt")
				assertOutcome(t, n, lifecycle.WriteUncertain, e, lifecycle.ErrReauthorize)
				latest := attestFixture(t, s, w, ctx, k)
				if latest.cp.Guard.Generation != 2 {
					t.Fatal("successor absent in confirmed fixture")
				}
				n, e = s.Reconcile(ctx, k, "logical-attempt")
				assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
				at, e = s.Refresh(ctx, k, "logical-attempt", nil)
				if !at.Empty() || e != lifecycle.ErrConflict || wire.Load() != 1 {
					t.Fatal("receipt authorized replay", e)
				}
			}
		})
	}
}

func TestWithdrawnContinuityBeforeWire(t *testing.T) {
	p := labPool(t, writer)
	key := syntheticKey(t)
	defer clear(key)
	var wire atomic.Int64
	f, _, _ := startRenewalProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key, func(w http.ResponseWriter, r *http.Request) { wire.Add(1); syntheticRefreshReply(w, "") })
	base, w, ctx, k, _ := seedRefresh(t, p, f)
	var checks atomic.Int64
	s := store(t, p, f.codec, allow, func(ctx context.Context, s custody.Snapshot) (bool, error) {
		if checks.Add(1) > 1 {
			return false, errors.New("fixture witness withdrawn")
		}
		return w.verify(ctx, s)
	})
	at, e := s.Refresh(ctx, k, "withdrawn", nil)
	if e != lifecycle.ErrReauthorize || !at.Empty() || wire.Load() != 0 {
		t.Fatal("unverified state dispatched", e)
	}
	row := attestFixture(t, base, w, ctx, k)
	if row.cp.State != lifecycle.DispatchArmed {
		t.Fatal("confirmed arm incorrectly reset")
	}
	at, e = base.Refresh(ctx, k, "different-attempt", nil)
	if e != lifecycle.ErrReauthorize || !at.Empty() || wire.Load() != 0 {
		t.Fatal("stale arm replayed", e)
	}
}
