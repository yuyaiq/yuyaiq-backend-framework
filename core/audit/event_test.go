package audit_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/audit"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

var instant = time.Date(2026, 1, 2, 3, 4, 5, 7, time.UTC)

func declaration() audit.Declaration {
	return audit.Declaration{ID: "e-1", Action: "shipment.accept", ObjectType: "shipment", ObjectID: "opaque-1", OccurredAt: instant, Outcome: audit.Completed, Correlation: "request-1"}
}
func scoped(id int64, actor string) context.Context {
	return tenant.WithTrustedScope(context.Background(), tenant.Scope{TenantID: id, CallerID: actor})
}

func TestContract(t *testing.T) {
	r, err := audit.NewRecorder("test-app", audit.Scoped, map[string][]string{"channel": {"api", "job"}, "status": {"expected"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := scoped(2, "reconciler")
	d := declaration()
	d.Metadata = map[string]string{"status": "expected", "channel": "job"}
	e, err := r.Internal(ctx, d, "reconciler")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := e.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	d.OccurredAt = d.OccurredAt.In(time.FixedZone("offset", -18000))
	d.Metadata = map[string]string{"channel": "job", "status": "expected"}
	e2, err := r.Internal(ctx, d, "reconciler")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := e2.Canonical()
	if !bytes.Equal(raw, b) || e.Key().Tenant != 2 || !bytes.Contains(raw, []byte(`"v":1`)) {
		t.Fatal("canonical identity, UTC or ordering")
	}
	if err = audit.ValidateEvidence(e.Key(), raw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte(`"v":1`), []byte(`"v":2`), 1), bytes.Replace(raw, []byte(`"id":"e-1"`), []byte(`"id":"e-2"`), 1)} {
		if audit.ValidateEvidence(e.Key(), bad) != audit.ErrIntegrity {
			t.Fatal("accepted invalid evidence")
		}
	}
	b[0] = 0
	preserved, _ := e.Canonical()
	if !bytes.Equal(preserved, raw) {
		t.Fatal("mutable event")
	}
}
func TestInvalidFields(t *testing.T) {
	r, _ := audit.NewRecorder("test-app", audit.Scoped, map[string][]string{"status": {"known"}})
	for name, mut := range map[string]func(*audit.Declaration){
		"id": func(d *audit.Declaration) { d.ID = " id " }, "action": func(d *audit.Declaration) { d.Action = "" },
		"object_type": func(d *audit.Declaration) { d.ObjectType = "" }, "object_id": func(d *audit.Declaration) { d.ObjectID = strings.Repeat("a", 81) },
		"correlation": func(d *audit.Declaration) { d.Correlation = "path/with/query?" }, "time": func(d *audit.Declaration) { d.OccurredAt = time.Time{} },
		"outcome": func(d *audit.Declaration) { d.Outcome = "ok" }, "credential": func(d *audit.Declaration) { d.Metadata = map[string]string{"authorization": "fixture"} },
		"unknown_value": func(d *audit.Declaration) { d.Metadata = map[string]string{"status": "unexpected"} },
		"size": func(d *audit.Declaration) {
			d.Metadata = map[string]string{"status": strings.Repeat("x", audit.MaxBytes+1)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := declaration()
			mut(&d)
			if _, err := r.Internal(scoped(1, "job"), d, "job"); err != audit.ErrValidation {
				t.Fatal(err)
			}
		})
	}
	for _, name := range []string{"access_token", "Client.Secret", "Set-Cookie", "connection-string", "request_body", "authorization"} {
		if _, err := audit.NewRecorder("test-app", audit.Global, map[string][]string{name: {"fixture"}}); err != audit.ErrValidation {
			t.Fatal(name, err)
		}
	}
	if _, err := audit.NewRecorder("other app", audit.Global, nil); err != audit.ErrValidation {
		t.Fatal(err)
	}
}

type provider struct {
	kind      security.PrincipalKind
	authority string
}

func (p provider) Authenticate(context.Context) (security.Identity, error) {
	return security.NewIdentity(security.SubjectKey{Authority: p.authority, Subject: "person"}, "external-a", p.kind)
}

func TestTrustedIdentity(t *testing.T) {
	r, _ := audit.NewRecorder("sample", audit.Scoped, nil)
	d := declaration()
	if _, err := r.Authenticated(scoped(1, "person"), d); err != audit.ErrScope {
		t.Fatal(err)
	}
	for _, p := range []provider{{security.Human, "https://authority.example/realm"}, {security.Workload, "issuer"}, {security.Unspecified, "issuer"}, {security.Human, "https://synthetic:fixture@authority.example"}} {
		b, err := security.NewBoundary(security.Bindings{Authenticator: p}, security.Authentication)
		if err != nil {
			t.Fatal(err)
		}
		ctx, err := b.Authenticate(scoped(1, "person"))
		if err != nil {
			t.Fatal(err)
		}
		e, err := r.Authenticated(ctx, d)
		if p.kind == security.Unspecified || strings.Contains(p.authority, "@") {
			if err != audit.ErrScope {
				t.Fatal(err)
			}
			continue
		}
		raw, _ := e.Canonical()
		if err != nil || !bytes.Contains(raw, []byte(`"provenance":"authenticated"`)) {
			t.Fatal(err)
		}
		wrong := tenant.WithTrustedScope(ctx, tenant.Scope{TenantID: 2, CallerID: "other"})
		if _, err = r.Authenticated(wrong, d); err != audit.ErrScope {
			t.Fatal(err)
		}
		if _, err = r.Internal(ctx, d, "person"); err != audit.ErrScope {
			t.Fatal(err)
		}
	}
	d.Outcome = audit.Attempt
	if _, err := r.Unknown(scoped(2, "proxy"), d); err != nil {
		t.Fatal(err)
	}
	d.Outcome = audit.Completed
	if _, err := r.Unknown(scoped(2, "proxy"), d); err != audit.ErrValidation {
		t.Fatal(err)
	}
	if _, err := r.Internal(context.Background(), d, "job"); err != audit.ErrScope {
		t.Fatal(err)
	}
	g, _ := audit.NewRecorder("global", audit.Global, nil)
	if _, err := g.Internal(scoped(1, "job"), d, "job"); err != audit.ErrScope {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Internal(ctx, d, "job"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type writerFunc func(context.Context, audit.Event) (audit.Receipt, error)

func (w writerFunc) Append(ctx context.Context, e audit.Event) (audit.Receipt, error) {
	return w(ctx, e)
}
func TestInformationalIsExplicit(t *testing.T) {
	r, _ := audit.NewRecorder("sample", audit.Global, nil)
	e, _ := r.Internal(context.Background(), declaration(), "job")
	calls := 0
	sink := func(err error) {
		calls++
		if err != audit.ErrUnavailable && err != audit.ErrUncertain {
			t.Fatal(err)
		}
	}
	if _, err := audit.Informational(context.Background(), writerFunc(func(context.Context, audit.Event) (audit.Receipt, error) {
		return audit.Receipt{}, errors.New("provider private details")
	}), e, sink); err != audit.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := audit.Informational(context.Background(), writerFunc(func(context.Context, audit.Event) (audit.Receipt, error) { return audit.Receipt{}, nil }), e, sink); err != audit.ErrUncertain {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal(calls)
	}
}

func BenchmarkContract(b *testing.B) {
	r, _ := audit.NewRecorder("sample", audit.Scoped, map[string][]string{"channel": {"job"}})
	ctx := scoped(1, "job")
	d := declaration()
	d.Metadata = map[string]string{"channel": "job"}
	b.Run("event", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := r.Internal(ctx, d, "job"); err != nil {
				b.Fatal(err)
			}
		}
	})
	e, _ := r.Internal(ctx, d, "job")
	b.Run("canonical", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := e.Canonical(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
