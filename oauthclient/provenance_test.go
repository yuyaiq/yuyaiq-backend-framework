package oauthclient

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

// Local stand-in for a trusted AEAD port. Not linked into the module.
type fixtureProtector struct{ a cipher.AEAD }

func newFixtureProtector(t *testing.T) fixtureProtector {
	t.Helper()
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	return fixtureProtector{a}
}

func (p fixtureProtector) Protect(_ context.Context, aad, plain []byte) ([]byte, error) {
	return p.a.Seal(nil, nil, plain, aad), nil
}
func (p fixtureProtector) Open(_ context.Context, aad, data []byte) ([]byte, error) {
	return p.a.Open(nil, nil, data, aad)
}

type failingProtector struct{}

func (failingProtector) Open(context.Context, []byte, []byte) ([]byte, error) {
	return nil, ErrCustodyUnavailable
}
func (failingProtector) Protect(context.Context, []byte, []byte) ([]byte, error) {
	return nil, errors.New("synthetic-sensitive-backend-detail")
}

type fixtureUntrustedProtector struct{ plain []byte }

func (p fixtureUntrustedProtector) Open(context.Context, []byte, []byte) ([]byte, error) {
	return slices.Clone(p.plain), nil
}
func (p fixtureUntrustedProtector) Protect(context.Context, []byte, []byte) ([]byte, error) {
	panic("foreign codec must not be invoked")
}

func fixtureBoundCodec(t *testing.T, f *fixture, p KeyProtector) *BoundGrantCodec {
	t.Helper()
	// The historical profile helper omits the optional OAuth2 issuer. Opt-in
	// provenance requires an explicit pinned issuer.
	f.cfg.profile.issuer = "https://issuer.fixture.example"
	f.o.cfg = f.cfg
	c, err := NewBoundGrantCodec(f.o, "cfg-1", "policy-1", p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func Test05E03AProvenance(t *testing.T) {
	ctx := context.Background()
	f := setupOperation(t, fixtureSpec{}, response(200,
		`{"access_token":"synthetic-access-canary","refresh_token":"synthetic-refresh-canary","token_type":"Bearer","scope":"read","expires_in":60}`))
	p := newFixtureProtector(t)
	c := fixtureBoundCodec(t, f, p)
	key := GrantKey{"tenant-A", "people", "principal-1", "grant-1"}
	req := operationalCodeRequest(t, f.cfg, []string{"read", "write"}, targetA)
	proven, at, err := c.Acquire(ctx, key, req)
	if err != nil || at.Empty() || f.seen.Load() != 1 {
		t.Fatalf("acquire failed: %v", err)
	}
	env, err := c.Seal(ctx, proven)
	if err != nil {
		t.Fatal(err)
	}
	alternate := func(config, policy string, change func(*Operations)) *BoundGrantCodec {
		o := *f.o
		o.cfg.binding = new(clientBinding)
		change(&o)
		out, e := NewBoundGrantCodec(&o, config, policy, p)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	copyCodec := alternate("cfg-1", "policy-1", func(*Operations) {})
	t.Run("P01_legitimate_rebind", func(t *testing.T) {
		g, err := copyCodec.Open(ctx, key, targetA, 1, env)
		m, ok := g.Metadata()
		if err != nil || !ok || g.state.scopes.binding != copyCodec.ops.cfg.binding ||
			g.state.scopes.binding == proven.state.scopes.binding || m.Key != key || m.ExpiresAt.IsZero() ||
			!slices.Equal(m.OriginalAuthority, []string{"read"}) || !slices.Equal(m.EffectiveScopes, []string{"read"}) {
			t.Fatalf("failed authenticated rebind: %v", err)
		}
		m.OriginalAuthority[0] = "write"
		m.EffectiveScopes[0] = "write"
		if _, err := copyCodec.ops.cfg.RefreshResponseContext(RefreshRequest{RefreshToken: g.state.refresh, OriginalGrant: g.state.scopes, Scopes: []string{"write"}}); err == nil {
			t.Fatal("scope expansion accepted")
		}
	})
	t.Run("P02_zero_untrusted_and_changed_material", func(t *testing.T) {
		if _, err := c.Seal(ctx, BoundGrant{}); !errors.Is(err, ErrGrantProvenance) {
			t.Fatal(err)
		}
		if _, err := c.Open(ctx, key, targetA, 1, GrantEnvelope{}); !errors.Is(err, ErrGrantProvenance) {
			t.Fatal(err)
		}
		buf := env.Ciphertext()
		buf[len(buf)-1] ^= 1
		for _, data := range [][]byte{buf, []byte(`{"Refresh":"synthetic-plaintext"}`)} {
			e, _ := NewGrantEnvelope(data)
			if _, err := c.Open(ctx, key, targetA, 1, e); !errors.Is(err, ErrGrantProvenance) {
				t.Fatal(err)
			}
		}
		if _, err := c.Open(ctx, key, targetA, 1, env); err != nil {
			t.Fatal("ciphertext aliases escaped")
		}
	})
	for _, tc := range []struct {
		name string
		k    GrantKey
		res  string
		gen  uint64
	}{
		{"tenant", GrantKey{"tenant-B", key.Namespace, key.Principal, key.GrantID}, targetA, 1},
		{"principal", GrantKey{key.Tenant, key.Namespace, "principal-2", key.GrantID}, targetA, 1},
		{"namespace", GrantKey{key.Tenant, "service", key.Principal, key.GrantID}, targetA, 1},
		{"grant", GrantKey{key.Tenant, key.Namespace, key.Principal, "grant-2"}, targetA, 1},
		{"resource", key, targetB, 1}, {"resource_absence", key, "", 1}, {"generation", key, targetA, 2},
	} {
		t.Run("P03_wrong_"+tc.name, func(t *testing.T) {
			if _, err := c.Open(ctx, tc.k, tc.res, tc.gen, env); !errors.Is(err, ErrGrantProvenance) {
				t.Fatal(err)
			}
		})
	}
	t.Run("P04_absent_authoritative_context", func(t *testing.T) {
		if _, err := c.Open(ctx, GrantKey{}, targetA, 1, env); !errors.Is(err, ErrGrantContext) {
			t.Fatal(err)
		}
		if _, _, err := c.Acquire(ctx, GrantKey{}, req); !errors.Is(err, ErrGrantContext) || f.seen.Load() != 1 {
			t.Fatal("unbound dispatch")
		}
		if _, _, err := c.Acquire(ctx, key, cc()); !errors.Is(err, ErrGrantContext) || f.seen.Load() != 1 {
			t.Fatal("client credentials became durable")
		}
		invalid := req
		invalid.Authorization = AuthorizationContext{}
		if _, _, err := c.Acquire(ctx, key, invalid); err == nil || f.seen.Load() != 1 {
			t.Fatal("dispatch without original authorization")
		}
	})
	for _, tc := range []struct {
		name, cfg, policy string
		mutate            func(*Operations)
	}{
		{"config", "cfg-2", "policy-1", func(*Operations) {}},
		{"policy", "cfg-1", "policy-2", func(*Operations) {}},
		{"issuer", "cfg-1", "policy-1", func(o *Operations) { o.cfg.profile.issuer = "https://different.fixture.example" }},
		{"client", "cfg-1", "policy-1", func(o *Operations) { o.cfg.identity.ID = "other-client" }},
		{"profile", "cfg-1", "policy-1", func(o *Operations) { o.cfg.profile.id = "other-profile" }},
		{"endpoint", "cfg-1", "policy-1", func(o *Operations) {
			o.cfg.profile.endpoints[TokenEndpoint] = "https://different.fixture.example/token"
		}},
		{"bounds", "cfg-1", "policy-1", func(o *Operations) { o.ttl = time.Minute }},
	} {
		t.Run("P05_wrong_"+tc.name, func(t *testing.T) {
			if _, err := alternate(tc.cfg, tc.policy, tc.mutate).Open(ctx, key, targetA, 1, env); !errors.Is(err, ErrGrantProvenance) {
				t.Fatal(err)
			}
		})
	}
	t.Run("P06_validated_scope_subsets", func(t *testing.T) {
		// An authenticated synthetic successor format exercises read-side
		// invariants; issuing a refresh successor is not a 03A API.
		build := func(ceiling, effective []string) GrantEnvelope {
			b, _ := json.Marshal(sealedPayload{provenanceDomain, ceiling, effective, time.Time{}, "synthetic-refresh-canary"})
			cipher, err := p.Protect(ctx, c.aad(key, targetA, 2), b)
			if err != nil {
				t.Fatal(err)
			}
			out, err := NewGrantEnvelope(cipher)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		g, err := c.Open(ctx, key, targetA, 2, build([]string{"read", "write"}, []string{"read"}))
		m, ok := g.Metadata()
		if err != nil || !ok || len(m.OriginalAuthority) != 2 || len(m.EffectiveScopes) != 1 || !m.ExpiresAt.IsZero() {
			t.Fatal("scope/unknown expiry collapsed")
		}
		for _, scopes := range []struct{ original, effective []string }{
			{[]string{"read", "forbidden"}, []string{"read"}},
			{[]string{"read"}, []string{"write"}},
			{[]string{"read", "read"}, []string{"read"}},
			{nil, []string{"read"}}, {[]string{"read"}, nil},
		} {
			if _, err := c.Open(ctx, key, targetA, 2, build(scopes.original, scopes.effective)); !errors.Is(err, ErrGrantProvenance) {
				t.Fatal(err)
			}
		}
	})
	t.Run("P07_foreign_codec_cannot_launder_material", func(t *testing.T) {
		data, _ := json.Marshal(sealedPayload{provenanceDomain, []string{"write"}, []string{"write"}, time.Time{}, "synthetic-alternate"})
		foreign, err := NewBoundGrantCodec(f.o, "cfg-1", "policy-1", fixtureUntrustedProtector{data})
		if err != nil {
			t.Fatal(err)
		}
		manufactured, err := foreign.Open(ctx, key, targetA, 1, env)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.Seal(ctx, manufactured); !errors.Is(err, ErrGrantProvenance) {
			t.Fatal("foreign capability accepted")
		}
	})
	t.Run("P09_codec_snapshots_operations_and_trust_identity", func(t *testing.T) {
		callerOps := *f.o
		trusted, err := NewBoundGrantCodec(&callerOps, "cfg-1", "policy-1", p)
		if err != nil {
			t.Fatal(err)
		}
		callerOps.cfg.profile.issuer = "https://untrusted.fixture.example"
		recovered, err := trusted.Open(ctx, key, targetA, 1, env)
		m, ok := recovered.Metadata()
		if err != nil || !ok || m.Issuer != f.cfg.profile.issuer {
			t.Fatal("configuration drifted after wiring")
		}
		retained := *trusted
		if _, err := retained.Seal(ctx, recovered); err != nil {
			t.Fatal(err)
		}
		foreign, err := NewBoundGrantCodec(f.o, "cfg-1", "policy-1", fixtureUntrustedProtector{})
		if err != nil {
			t.Fatal(err)
		}
		*trusted = *foreign
		if _, err := trusted.Seal(ctx, recovered); !errors.Is(err, ErrGrantProvenance) {
			t.Fatal("capability escaped original custody boundary")
		}
	})
	t.Run("P08_secret_representation_and_sanitization", func(t *testing.T) {
		for _, v := range []any{proven, c, env, env.Ciphertext(), at} {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			slog.New(slog.NewJSONHandler(&log, nil)).Info("fixture", "value", v)
			text := fmt.Sprintf("%#v %v %s %s", v, v, b, log.String())
			for _, canary := range []string{"synthetic-refresh-canary", "synthetic-access-canary", wireSecret} {
				if strings.Contains(text, canary) {
					t.Fatal("sensitive representation")
				}
			}
		}
		plain, err := p.Open(ctx, c.aad(key, targetA, 1), env.Ciphertext())
		if err != nil || bytes.Contains(plain, []byte("synthetic-access-canary")) ||
			bytes.Contains(plain, []byte(req.Code.Reveal())) || bytes.Contains(plain, []byte(req.PKCEVerifier.Reveal())) {
			t.Fatal("disallowed material persisted")
		}
		unavailable, err := NewBoundGrantCodec(f.o, "cfg-1", "policy-1", failingProtector{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = unavailable.Open(ctx, key, targetA, 1, env); !errors.Is(err, ErrCustodyUnavailable) {
			t.Fatal(err)
		}
		g := unavailable.bind(key, proven.state.scopes, proven.state.refresh, time.Time{}, 1)
		if _, err = unavailable.Seal(ctx, g); err != ErrCustodyUnavailable {
			t.Fatal("unsafe custody error")
		}
	})
}

func Test05E03ANoProvenanceFromIncompleteExchange(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"no_refresh", okAT, ErrGrantProvenance},
		{"provider_scope_expansion", `{"access_token":"synthetic-at","refresh_token":"synthetic-rt","token_type":"Bearer","scope":"write"}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupOperation(t, fixtureSpec{}, response(200, tc.body))
			c := fixtureBoundCodec(t, f, newFixtureProtector(t))
			g, at, err := c.Acquire(context.Background(), GrantKey{"t", "people", "p", "g"}, operationalCodeRequest(t, f.cfg, []string{"read"}, targetA))
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || !at.Empty() || f.seen.Load() != 1 {
				t.Fatal("invalid exchange returned output or retried")
			}
			if _, ok := g.Metadata(); ok {
				t.Fatal("provenance from invalid exchange")
			}
		})
	}
}
