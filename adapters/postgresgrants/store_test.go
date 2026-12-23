package postgresgrants

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/cryptoprotection"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

type testCipher struct {
	cipher.AEAD
	opens atomic.Int64
}
type rejection struct{}

func (rejection) Error() string         { return "synthetic rejection" }
func (rejection) CryptoFailure() string { return "rejected" }
func (p *testCipher) Seal(_ context.Context, _ string, b, a []byte) (uint32, []byte, error) {
	return 1, p.AEAD.Seal(nil, nil, b, a), nil
}
func (p *testCipher) Open(_ context.Context, _ string, v uint32, b, a []byte) ([]byte, error) {
	p.opens.Add(1)
	if v != 1 {
		return nil, rejection{}
	}
	m, e := p.AEAD.Open(nil, nil, b, a)
	if e != nil {
		return nil, rejection{}
	}
	return m, nil
}
func (p *testCipher) Rewrap(ctx context.Context, k string, v uint32, b, a []byte) (uint32, []byte, error) {
	m, e := p.Open(ctx, k, v, b, a)
	if e != nil {
		return 0, nil, e
	}
	defer clear(m)
	return p.Seal(ctx, k, m, a)
}

type witness struct {
	mu          sync.RWMutex
	admitted    map[oauth.GrantKey][32]byte
	unavailable bool
}

func (w *witness) verify(_ context.Context, s custody.Snapshot) (bool, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.unavailable {
		return false, errors.New("synthetic witness internal detail")
	}
	x, ok := w.admitted[s.Key]
	return ok && x == s.Digest(), nil
}
func (w *witness) allow(k oauth.GrantKey, r lifecycle.Record) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.admitted[k] = custody.Describe(k, r.Grant.Checkpoint(), r.Envelope.Ciphertext()).Digest()
}
func labDSN(t testing.TB, name string) string {
	t.Helper()
	d := os.Getenv(name)
	if d == "" {
		if os.Getenv("YBF_GRANT_REQUIRE_LAB") == "1" {
			t.Fatal("isolated lab required")
		}
		t.Skip("isolated PostgreSQL lab not configured")
	}
	c, e := pgxpool.ParseConfig(d)
	if e != nil || c.ConnConfig.Host != "127.0.0.1" || c.ConnConfig.Database != "ybf_grant_lab" || c.ConnConfig.Port < 40000 || len(c.ConnConfig.Fallbacks) != 0 {
		t.Fatal("dedicated loopback lab only")
	}
	return d
}
func labPool(t testing.TB, name string) *pgxpool.Pool {
	t.Helper()
	ctx, done := context.WithTimeout(context.Background(), 4*time.Second)
	defer done()
	p, e := postgres.Open(ctx, labDSN(t, name), 8)
	if e != nil {
		t.Fatal("isolated pool unavailable")
	}
	t.Cleanup(p.Close)
	return p
}

const writer = "YBF_GRANT_LAB_WRITER"
const migrator = "YBF_GRANT_LAB_OWNER"
const resource = "https://resources.fixture.example/a"
const cb = "https://client.fixture.example/callback"

func scope(n int64, caller string) context.Context {
	return tenant.WithTrustedScope(context.Background(), tenant.Scope{TenantID: n, CallerID: caller})
}
func baseKey(id string) oauth.GrantKey {
	return oauth.GrantKey{Tenant: "11", Namespace: "test", Principal: "subject-a", GrantID: id}
}
func allow(_ context.Context, k oauth.GrantKey) (string, error) {
	if k.Namespace != "test" {
		return "", lifecycle.ErrUnauthorized
	}
	return resource, nil
}

type ignition struct {
	origin, ca string
	cfg        oauth.Config
	codec      *oauth.BoundGrantCodec
	c          *testCipher
}

func compose(t testing.TB, origin, ca string, key []byte, clientID, policy string) ignition {
	t.Helper()
	p, e := oauth.NewProfile(oauth.ProfileSpec{ID: "isolated", Protocol: oauth.OAuth2, Issuer: origin, TokenURL: origin + "/token", AuthorizationURL: origin + "/auth", AllowedOrigins: []string{origin}, Grants: []oauth.Grant{oauth.AuthorizationCode, oauth.RefreshToken}, ClientAuthentication: []oauth.AuthMethod{oauth.ClientSecretBasic}, Scopes: []string{"read"}, Resources: []string{resource}, PKCES256: true})
	if e != nil {
		t.Fatal(e)
	}
	ref, e := oauth.NewCredentialRef("synthetic-ref-" + clientID)
	if e != nil {
		t.Fatal("synthetic client reference")
	}
	config, e := oauth.NewConfig(p, oauth.ClientIdentity{ID: clientID, RedirectURIs: []string{cb}}, oauth.ClientAuth{Method: oauth.ClientSecretBasic, Credential: ref}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	ops, e := oauth.NewOperations(config, func(_ context.Context, requested oauth.CredentialRef) (oauth.Secret, error) {
		if requested.ReferenceID() != ref.ReferenceID() {
			return oauth.Secret{}, errors.New("unbound synthetic client reference")
		}
		return oauth.NewSecret("isolated-synthetic-client-material-" + clientID), nil
	}, oauth.OperationOptions{RootCAFile: ca})
	if e != nil {
		t.Fatal(e)
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		t.Fatal(e)
	}
	a, e := cipher.NewGCMWithRandomNonce(b)
	if e != nil {
		t.Fatal(e)
	}
	c := &testCipher{AEAD: a}
	engine, e := cryptoprotection.New(c)
	if e != nil {
		t.Fatal(e)
	}
	p2, e := custody.NewProtector(engine, "synthetic-lab", "grant")
	if e != nil {
		t.Fatal(e)
	}
	codec, e := oauth.NewBoundGrantCodec(ops, "fixture-cfg", policy, p2)
	if e != nil {
		t.Fatal(e)
	}
	return ignition{origin, ca, config, codec, c}
}
func startProvider(t testing.TB, ca string, key []byte) (ignition, string, *atomic.Int64) {
	t.Helper()
	return startRenewalProvider(t, ca, key, nil)
}
func startRenewalProvider(t testing.TB, ca string, key []byte, refresh http.HandlerFunc) (ignition, string, *atomic.Int64) {
	t.Helper()
	canary := randomToken(t)
	seen := new(atomic.Int64)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/token" || r.ParseForm() != nil {
			t.Error("unexpected operation")
			w.WriteHeader(500)
			return
		}
		client, secret, ok := r.BasicAuth()
		if !ok || secret != "isolated-synthetic-client-material-"+client {
			t.Error("synthetic credentials did not follow the configured client")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Form.Get("grant_type") == "refresh_token" && refresh != nil {
			refresh(w, r)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" {
			t.Error("unexpected grant type")
			w.WriteHeader(500)
			return
		}
		seen.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "synthetic-at", "refresh_token": canary, "token_type": "Bearer", "scope": "read", "expires_in": 60})
	}))
	t.Cleanup(srv.Close)
	if os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600) != nil {
		t.Fatal("fixture CA setup failed")
	}
	return compose(t, srv.URL, ca, key, "synthetic-client", "fixture-policy"), canary, seen
}
func randomToken(t testing.TB) string {
	t.Helper()
	b := make([]byte, 24)
	if _, e := rand.Read(b); e != nil {
		t.Fatal("fixture entropy")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func syntheticKey(t testing.TB) []byte {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal("fixture entropy")
	}
	return b
}
func acquire(t testing.TB, ctx context.Context, w ignition, k oauth.GrantKey, rest time.Time) lifecycle.Record {
	t.Helper()
	v := strings.Repeat("v", 43)
	h := sha256.Sum256([]byte(v))
	a, e := w.cfg.BindAuthorizationS256(cb, []string{"read"}, resource, base64.RawURLEncoding.EncodeToString(h[:]))
	if e != nil {
		t.Fatal(e)
	}
	g, _, e := w.codec.Acquire(ctx, k, oauth.AcquisitionRequest{Grant: oauth.AuthorizationCode, Code: oauth.NewSecret("synthetic-code"), PKCEVerifier: oauth.NewSecret(v), RedirectURI: cb, Scopes: []string{"read"}, Resource: resource, Authorization: a})
	if e != nil {
		t.Fatal(e)
	}
	row, e := lifecycle.Register(g, rest)
	if e != nil {
		t.Fatal(e)
	}
	env, e := w.codec.Seal(ctx, g)
	if e != nil {
		t.Fatal(e)
	}
	return lifecycle.Record{Grant: row, Envelope: env}
}
func store(t testing.TB, p *pgxpool.Pool, codec *oauth.BoundGrantCodec, a Authorize, v custody.VerifyContinuity) *Store {
	t.Helper()
	s, e := New(context.Background(), p, codec, a, v, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func assertOutcome(t testing.TB, actual, wanted lifecycle.WriteOutcome, e, want error) {
	t.Helper()
	if actual != wanted || !errors.Is(e, want) {
		t.Fatalf("outcome=%v err=%v", actual, e)
	}
}
func TestLocalPersistenceAndContinuity(t *testing.T) {
	pool := labPool(t, writer)
	key := syntheticKey(t)
	defer clear(key)
	f, canary, seen := startProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key)
	w := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	s := store(t, pool, f.codec, allow, w.verify)
	ctx := scope(11, "subject-a")
	k := baseKey(randomToken(t))
	row := acquire(t, ctx, f, k, time.Now().Add(-time.Second))
	n, e := s.Insert(ctx, k, "register", row)
	assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
	if _, e = s.Load(ctx, k); e != lifecycle.ErrReauthorize {
		t.Fatal(e)
	}
	if f.c.opens.Load() != 1 || seen.Load() != 1 {
		t.Fatal("cryptography or OAuth called before continuity")
	}
	t.Run("absent_or_unavailable_evidence_no_open", func(t *testing.T) {
		no := store(t, pool, f.codec, allow, nil)
		if _, e := no.Load(ctx, k); e != lifecycle.ErrReauthorize {
			t.Fatal(e)
		}
		w.unavailable = true
		if _, e := s.Load(ctx, k); e != lifecycle.ErrReauthorize {
			t.Fatal(e)
		}
		w.unavailable = false
		if f.c.opens.Load() != 1 || seen.Load() != 1 {
			t.Fatal("side effects from failed continuity")
		}
	})
	w.allow(k, row)
	t.Run("persisted_envelope_and_receipt", func(t *testing.T) {
		stored, e := s.Load(ctx, k)
		if e != nil || stored.Grant.Metadata().Key != k || !bytes.Equal(stored.Envelope.Ciphertext(), row.Envelope.Ciphertext()) {
			t.Fatal("readback mismatch", e)
		}
		raw, e := s.read(ctx, target{k, 11, resource})
		if e != nil || len(raw.rawEnvelope) == 0 {
			t.Fatal(e)
		}
		for _, marker := range []string{canary, "synthetic-at", "synthetic-code"} {
			if bytes.Contains(raw.rawEnvelope, []byte(marker)) || bytes.Contains(raw.rawCP, []byte(marker)) {
				t.Fatal("plaintext persisted")
			}
		}
		n, e := s.Reconcile(ctx, k, "register")
		assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
		n, e = s.Reconcile(ctx, k, "unknown")
		assertOutcome(t, n, lifecycle.WriteUncertain, e, lifecycle.ErrUncertain)
	})
	t.Run("scope_authorization_before_decryption", func(t *testing.T) {
		before := f.c.opens.Load()
		for _, wrong := range []context.Context{context.Background(), scope(22, "subject-a"), scope(11, "subject-b")} {
			if _, e := s.Load(wrong, k); e != lifecycle.ErrUnauthorized {
				t.Fatal(e)
			}
		}
		cross := k
		cross.Namespace = "other"
		if _, e := s.Load(ctx, cross); e != lifecycle.ErrUnauthorized {
			t.Fatal(e)
		}
		if f.c.opens.Load() != before {
			t.Fatal("unauthorized decryption")
		}
		distinct := k
		distinct.Tenant = "22"
		other := scope(22, "subject-a")
		nr := acquire(t, other, f, distinct, time.Now().Add(-time.Second))
		n, e := s.Insert(other, distinct, "register", nr)
		assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
		w.allow(distinct, nr)
		z, e := s.Load(other, distinct)
		if e != nil || z.Grant.Metadata().Key != distinct || bytes.Equal(z.Envelope.Ciphertext(), row.Envelope.Ciphertext()) {
			t.Fatal("cross tenant record", e)
		}
	})
	t.Run("configuration_and_resource_binding", func(t *testing.T) {
		alt := compose(t, f.origin, f.ca, key, "other-client", "fixture-policy")
		rejected := store(t, pool, alt.codec, allow, w.verify)
		if _, e := rejected.Load(ctx, k); e != oauth.ErrGrantProvenance {
			t.Fatal(e)
		}
		wrongResource := store(t, pool, f.codec, func(context.Context, oauth.GrantKey) (string, error) { return "", nil }, w.verify)
		if _, e := wrongResource.Load(ctx, k); e != oauth.ErrGrantProvenance {
			t.Fatal(e)
		}
	})
	t.Run("cas_conflict_invalidation_and_retain", func(t *testing.T) {
		g, e := row.Grant.Advance(lifecycle.Change{Expected: row.Grant.Guard(), Event: lifecycle.Invalidate}, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		next := lifecycle.Record{Grant: g}
		var ok, conflict atomic.Int64
		var wg sync.WaitGroup
		for _, id := range []lifecycle.MutationID{"disable-A", "disable-B"} {
			wg.Go(func() {
				n, e := s.CompareAndSwap(ctx, k, id, row.Grant.Guard(), next)
				switch {
				case n == lifecycle.WriteCommitted && e == nil:
					ok.Add(1)
				case n == lifecycle.WriteRejected && (e == lifecycle.ErrConflict || e == lifecycle.ErrReauthorize):
					conflict.Add(1)
				default:
					t.Error(n, e)
				}
			})
		}
		wg.Wait()
		if ok.Load() != 1 || conflict.Load() != 1 {
			t.Fatal("expected exactly one CAS")
		}
		if _, e = s.Load(ctx, k); e != lifecycle.ErrReauthorize {
			t.Fatal("old evidence after CAS", e)
		}
		w.allow(k, next)
		before := f.c.opens.Load()
		if _, e := custody.Recover(ctx, w.verify, f.codec, k, resource, row.Grant.Checkpoint(), row.Envelope.Ciphertext()); e != lifecycle.ErrReauthorize || f.c.opens.Load() != before {
			t.Fatal("old authentic checkpoint accepted")
		}
		got, e := s.Load(ctx, k)
		if e != nil || got.Grant.State() != lifecycle.Disabled || len(got.Envelope.Ciphertext()) != 0 {
			t.Fatal("disable did not clear active material", e)
		}
		n, e := s.Reconcile(ctx, k, "register")
		assertOutcome(t, n, lifecycle.WriteUncertain, e, lifecycle.ErrUncertain)
		retired, e := next.Grant.Advance(lifecycle.Change{Expected: g.Guard(), Event: lifecycle.Retire}, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		n, e = s.CompareAndSwap(ctx, k, "retire", g.Guard(), lifecycle.Record{Grant: retired})
		assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
		n, e = s.Insert(ctx, k, "reuse", row)
		assertOutcome(t, n, lifecycle.WriteRejected, e, lifecycle.ErrConflict)
	})
	t.Run("writer_cannot_delete_receipts_or_inject_schema", func(t *testing.T) {
		for _, q := range []string{"DELETE FROM ybf_grants.receipt", "TRUNCATE ybf_grants.grant_state", "UPDATE ybf_grants.receipt SET digest=digest"} {
			if _, e := pool.Exec(ctx, q); e == nil {
				t.Fatal("role exceeds contract")
			}
		}
		admin := labPool(t, migrator)
		if s, e := New(ctx, admin, f.codec, allow, w.verify, time.Second); s != nil || e != lifecycle.ErrInvalidState {
			t.Fatal("owner accepted as runtime", e)
		}
	})
}

type traceCommit struct{ flag *atomic.Bool }

func (t traceCommit) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.EqualFold(d.SQL, "commit") {
		t.flag.Store(true)
	}
	return ctx
}
func (traceCommit) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type dropReply struct {
	net.Conn
	flag *atomic.Bool
}

func (c dropReply) Read(b []byte) (int, error) {
	n, e := c.Conn.Read(b)
	if bytes.Contains(b[:n], []byte("COMMIT\x00")) && c.flag.CompareAndSwap(true, false) {
		_ = c.Conn.Close()
		return 0, errors.New("fixture missing reply")
	}
	return n, e
}
func TestUncertainWriteReconcilesWithoutReplay(t *testing.T) {
	pool := labPool(t, writer)
	ctx := scope(11, "subject-a")
	key := syntheticKey(t)
	defer clear(key)
	f, _, called := startProvider(t, filepath.Join(t.TempDir(), "ca.pem"), key)
	w := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	k := baseKey(randomToken(t))
	row := acquire(t, ctx, f, k, time.Now().Add(time.Minute))
	c, e := pgxpool.ParseConfig(labDSN(t, writer))
	if e != nil {
		t.Fatal("fixture config")
	}
	flag := new(atomic.Bool)
	c.ConnConfig.Tracer = traceCommit{flag}
	c.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, e := (&net.Dialer{}).DialContext(ctx, network, addr)
		if e != nil {
			return nil, e
		}
		return dropReply{conn, flag}, nil
	}
	interrupted, e := pgxpool.NewWithConfig(ctx, c)
	if e != nil {
		t.Fatal("fixture pool")
	}
	defer interrupted.Close()
	s := store(t, interrupted, f.codec, allow, w.verify)
	n, e := s.Insert(ctx, k, "register", row)
	assertOutcome(t, n, lifecycle.WriteUncertain, e, lifecycle.ErrUncertain)
	stable := store(t, pool, f.codec, allow, w.verify)
	n, e = stable.Reconcile(ctx, k, "register")
	assertOutcome(t, n, lifecycle.WriteUncertain, e, lifecycle.ErrReauthorize)
	w.allow(k, row)
	n, e = stable.Reconcile(ctx, k, "register")
	assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
	if called.Load() != 1 {
		t.Fatal("external operation was replayed")
	}
}

// Separate go test processes and PG restart are driven by lab.sh. Files below
// are synthetic side inputs in a private transient dir, never evidence or
// a proposed production continuity provider.
func TestRestartProcess(t *testing.T) {
	phase := os.Getenv("YBF_GRANT_PHASE")
	if phase == "" {
		t.Skip("use laboratory restart phases")
	}
	pool := labPool(t, writer)
	ctx := scope(11, "subject-a")
	k := baseKey("restart-fixture")
	d := os.Getenv("YBF_GRANT_WITNESS_DIR")
	ca := filepath.Join(d, "ca.pem")
	w := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	put := func(n string, b []byte) {
		if os.WriteFile(filepath.Join(d, n), b, 0600) != nil {
			t.Fatal("fixture write")
		}
	}
	get := func(n string) []byte {
		b, e := os.ReadFile(filepath.Join(d, n))
		if e != nil {
			t.Fatal("fixture read")
		}
		return b
	}
	if phase == "seed" {
		key := syntheticKey(t)
		defer clear(key)
		f, _, _ := startProvider(t, ca, key)
		row := acquire(t, ctx, f, k, time.Now().Add(time.Hour))
		s := store(t, pool, f.codec, allow, nil)
		n, e := s.Insert(ctx, k, "restart-insert", row)
		assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
		x := custody.Describe(k, row.Grant.Checkpoint(), row.Envelope.Ciphertext()).Digest()
		put("key", key)
		put("origin", []byte(f.origin))
		put("digest", x[:])
		return
	}
	if phase != "restore" {
		t.Fatal("unknown fixture phase")
	}
	key := get("key")
	defer clear(key)
	f := compose(t, string(get("origin")), ca, key, "synthetic-client", "fixture-policy")
	s := store(t, pool, f.codec, allow, w.verify)
	if _, e := s.Load(ctx, k); e != lifecycle.ErrReauthorize || f.c.opens.Load() != 0 {
		t.Fatal("restore bypass", e)
	}
	w.admitted[k] = [32]byte(get("digest"))
	got, e := s.Load(ctx, k)
	if e != nil || got.Grant.State() != lifecycle.Active || f.c.opens.Load() != 1 {
		t.Fatal("verified restore failed", e)
	}
	n, e := s.Reconcile(ctx, k, "restart-insert")
	assertOutcome(t, n, lifecycle.WriteCommitted, e, nil)
}

func BenchmarkAdmittedGrantRead(b *testing.B) {
	pool := labPool(b, writer)
	ctx := scope(11, "subject-a")
	key := syntheticKey(b)
	defer clear(key)
	f, _, _ := startProvider(b, filepath.Join(b.TempDir(), "ca.pem"), key)
	k := baseKey(randomToken(b))
	row := acquire(b, ctx, f, k, time.Now().Add(time.Hour))
	w := &witness{admitted: make(map[oauth.GrantKey][32]byte)}
	w.allow(k, row)
	s := store(b, pool, f.codec, allow, w.verify)
	n, e := s.Insert(ctx, k, "bench", row)
	assertOutcome(b, n, lifecycle.WriteCommitted, e, nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, e := s.Load(ctx, k); e != nil {
			b.Fatal(fmt.Errorf("readback: %w", e))
		}
	}
}
