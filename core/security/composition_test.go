package security

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type configuredSource struct {
	authority, endpoint string
	result              Identity
	calls               atomic.Int64
	fail                atomic.Bool
}

func (s *configuredSource) CompositionAuthentication() (string, string) {
	return s.authority, s.endpoint
}
func (s *configuredSource) Authenticate(context.Context) (Identity, error) {
	s.calls.Add(1)
	if s.fail.Load() {
		return Identity{}, ErrUnauthenticated
	}
	return s.result, nil
}

type localTarget struct {
	calls     atomic.Int64
	operation func(context.Context, Identity, Operation) (Decision, error)
	resource  func(context.Context, Identity, Operation, Resource) (Decision, error)
}

func (t *localTarget) AuthorizeOperation(c context.Context, id Identity, o Operation) (Decision, error) {
	t.calls.Add(1)
	if t.operation != nil {
		return t.operation(c, id, o)
	}
	return Allow, nil
}
func (t *localTarget) AuthorizeResource(c context.Context, id Identity, o Operation, r Resource) (Decision, error) {
	t.calls.Add(1)
	if t.resource != nil {
		return t.resource(c, id, o, r)
	}
	return Allow, nil
}

type composedTarget struct {
	localTarget
	authority, endpoint string
	mech                DelegationMechanism
}

func (t *composedTarget) CompositionAuthorization(Capabilities) (string, string, DelegationMechanism) {
	return t.authority, t.endpoint, t.mech
}

const testingAuthority = "https://issuer.example.invalid/realm"
const testingEndpoint = "https://authority.example.invalid/introspect"
const testingDestination = "https://authorization.example.invalid/decision"

func compIdentity(t *testing.T, a, s, tenant string, k PrincipalKind) Identity {
	t.Helper()
	id, e := NewIdentity(SubjectKey{Authority: a, Subject: s}, tenant, k)
	if e != nil {
		t.Fatal(e)
	}
	return id
}
func compFixture(t *testing.T) (CompositionConfig, *configuredSource, *composedTarget) {
	t.Helper()
	auth := &configuredSource{authority: testingAuthority, endpoint: testingEndpoint, result: compIdentity(t, testingAuthority, "subject", "external", Human)}
	recipient := &composedTarget{authority: testingAuthority, endpoint: testingDestination, mech: VerifiedIdentityHTTPS}
	c := CompositionConfig{Bindings: Bindings{Authenticator: auth, OperationAuthorizer: recipient}, Required: Authentication | OperationAuthorization,
		Authority: testingAuthority, AuthenticationEndpoint: testingEndpoint, Trust: []TrustBinding{{Source: auth, Recipient: recipient,
			Capability: OperationAuthorization, Mechanism: VerifiedIdentityHTTPS, Destination: testingDestination, RemoteAcceptsIdentity: true}}}
	return c, auth, recipient
}
func prepComp(ctx context.Context) (context.Context, error) { return ctx, nil }
func TestCompositionConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		update func(*CompositionConfig)
	}{
		{"authority", func(c *CompositionConfig) { c.Authority += "2" }},
		{"invalid-authority", func(c *CompositionConfig) { c.Authority = " " }},
		{"auth-endpoint", func(c *CompositionConfig) { c.AuthenticationEndpoint = "https://different.invalid/i" }},
		{"auth-endpoint-required", func(c *CompositionConfig) { c.AuthenticationEndpoint = "" }},
		{"typed-nil-auth", func(c *CompositionConfig) { c.Bindings.Authenticator = (*configuredSource)(nil) }},
		{"typed-nil-authorizer", func(c *CompositionConfig) { c.Bindings.OperationAuthorizer = (*composedTarget)(nil) }},
		{"nil-required-auth", func(c *CompositionConfig) { c.Bindings.Authenticator = nil }},
		{"nil-required-resource", func(c *CompositionConfig) { c.Required |= ResourceAuthorization }},
		{"missing-edge", func(c *CompositionConfig) { c.Trust = nil }},
		{"duplicated-edge", func(c *CompositionConfig) { c.Trust = append(c.Trust, c.Trust[0]) }},
		{"contradictory-edge", func(c *CompositionConfig) {
			other := c.Trust[0]
			other.Destination += "2"
			c.Trust = append(c.Trust, other)
		}},
		{"wrong-instance-same-issuer", func(c *CompositionConfig) {
			c.Trust[0].Source = &configuredSource{authority: testingAuthority, endpoint: testingEndpoint}
		}},
		{"wrong-receiver", func(c *CompositionConfig) {
			c.Trust[0].Recipient = &composedTarget{authority: testingAuthority, endpoint: testingDestination, mech: VerifiedIdentityHTTPS}
		}},
		{"destination-mismatch", func(c *CompositionConfig) { c.Trust[0].Destination += "2" }},
		{"invalid-destination", func(c *CompositionConfig) { c.Trust[0].Destination = "http://auth.invalid/op" }},
		{"capability", func(c *CompositionConfig) { c.Trust[0].Capability = ResourceAuthorization }},
		{"incompatible", func(c *CompositionConfig) { c.Trust[0].Mechanism = InProcess }},
		{"remote-contract-required", func(c *CompositionConfig) { c.Trust[0].RemoteAcceptsIdentity = false }},
		{"no-authentication-required", func(c *CompositionConfig) { c.Required = OperationAuthorization }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, a, b := compFixture(t)
			tc.update(&c)
			if _, e := NewComposedBoundary(c); e == nil || a.calls.Load() != 0 || b.calls.Load() != 0 {
				t.Fatal("invalid config accepted or contacted provider")
			}
		})
	}
	t.Run("immutable-trust", func(t *testing.T) {
		c, a, r := compFixture(t)
		r.operation = func(ctx context.Context, id Identity, o Operation) (Decision, error) {
			if !VerifyDelegation(ctx, r, id, o, nil, testingDestination) {
				return Unavailable, ErrInvalidRequest
			}
			return Allow, nil
		}
		b, e := NewComposedBoundary(c)
		if e != nil {
			t.Fatal(e)
		}
		c.Trust[0].Destination += "2"
		c.Trust[0].Recipient = nil
		c.Authority += "2"
		c.Bindings.Authenticator = nil
		_, e = b.AuthenticateRequest(t.Context(), prepComp, func(ctx context.Context) error {
			d, e := b.AuthorizeOperation(ctx, "read")
			if d != Allow || e != nil {
				t.Fatal(d, e)
			}
			return nil
		})
		if e != nil || a.calls.Load() != 1 || r.calls.Load() != 1 {
			t.Fatal(e)
		}
	})
}

func TestCompositionProvenance(t *testing.T) {
	c, auth, r := compFixture(t)
	b, e := NewComposedBoundary(c)
	if e != nil {
		t.Fatal(e)
	}
	other, e := NewComposedBoundary(c)
	if e != nil {
		t.Fatal(e)
	}
	if ctx, e := b.Authenticate(t.Context()); ctx != nil || !errors.Is(e, ErrUnauthenticated) {
		t.Fatal("accepted unscoped authentication")
	}
	if d, e := b.AuthorizeOperation(context.WithValue(t.Context(), identityKey{}, auth.result), "read"); d != Unavailable || !errors.Is(e, ErrUnauthenticated) {
		t.Fatal("accepted identity without proof")
	}
	t.Run("substitutions", func(t *testing.T) {
		_, e := b.AuthenticateRequest(t.Context(), prepComp, func(ctx context.Context) error {
			for _, id := range []Identity{
				compIdentity(t, testingAuthority, "other", "external", Human),
				compIdentity(t, testingAuthority+"/other", "subject", "external", Human),
				compIdentity(t, testingAuthority, "subject", "other", Human),
				compIdentity(t, testingAuthority, "subject", "external", Workload),
			} {
				if d, e := b.AuthorizeOperation(context.WithValue(ctx, identityKey{}, id), "read"); d != Unavailable || !errors.Is(e, ErrUnauthenticated) {
					t.Fatal("identity substitution accepted")
				}
			}
			if d, e := other.AuthorizeOperation(ctx, "read"); d != Unavailable || !errors.Is(e, ErrUnauthenticated) {
				t.Fatal("cross composition proof accepted")
			}
			return nil
		})
		if e != nil || r.calls.Load() != 0 {
			t.Fatal(e)
		}
	})
	t.Run("previous-generation", func(t *testing.T) {
		defer auth.fail.Store(false)
		_, e := b.AuthenticateRequest(t.Context(), prepComp, func(ctx context.Context) error {
			auth.fail.Store(true)
			if _, e := b.Authenticate(ctx); !errors.Is(e, ErrUnauthenticated) {
				t.Fatal(e)
			}
			if d, e := b.AuthorizeOperation(ctx, "read"); d != Unavailable || !errors.Is(e, ErrUnauthenticated) {
				t.Fatal("stale generation")
			}
			return nil
		})
		if !errors.Is(e, ErrUnauthenticated) || r.calls.Load() != 0 {
			t.Fatal(e)
		}
	})
	t.Run("previous-request", func(t *testing.T) {
		var old context.Context
		_, e := b.AuthenticateRequest(t.Context(), prepComp, func(ctx context.Context) error { old = ctx; return nil })
		if e != nil {
			t.Fatal(e)
		}
		if _, e := b.AuthenticateRequest(t.Context(), func(context.Context) (context.Context, error) { return old, nil }, nil); !errors.Is(e, ErrInvalidConfiguration) {
			t.Fatal(e)
		}
		if d, e := b.AuthorizeOperation(old, "read"); d != Unavailable || !errors.Is(e, context.Canceled) {
			t.Fatal("stale request", d, e)
		}
	})
	t.Run("wrong-authority-decision", func(t *testing.T) {
		original := auth.result
		defer func() { auth.result = original }()
		auth.result = compIdentity(t, testingAuthority+"/other", "subject", "external", Human)
		if _, e := b.AuthenticateRequest(t.Context(), prepComp, nil); !errors.Is(e, ErrUnauthenticated) {
			t.Fatal(e)
		}
	})
}

func TestDelegationExactAndEphemeral(t *testing.T) {
	type fixtureKey struct{}
	c, auth, r := compFixture(t)
	b, e := NewComposedBoundary(c)
	if e != nil {
		t.Fatal(e)
	}
	var used context.Context
	want := auth.result
	r.operation = func(ctx context.Context, id Identity, op Operation) (Decision, error) {
		used = ctx
		if ctx.Value(fixtureKey{}) != nil || id != want || !VerifyDelegation(ctx, r, id, op, nil, testingDestination) {
			t.Fatal("missing grant or private evidence exposed")
		}
		other := &composedTarget{}
		obj := Resource{Type: "doc", Reference: "fixture"}
		invalid := []bool{VerifyDelegation(ctx, other, id, op, nil, testingDestination), VerifyDelegation(ctx, r, id, "other", nil, testingDestination),
			VerifyDelegation(ctx, r, id, op, &obj, testingDestination), VerifyDelegation(ctx, r, id, op, nil, testingDestination+"/other"),
			VerifyDelegation(ctx, r, compIdentity(t, testingAuthority, "subject", "different", Human), op, nil, testingDestination)}
		for _, v := range invalid {
			if v {
				t.Fatal("grant matched wrong target metadata")
			}
		}
		return Deny, nil
	}
	_, e = b.AuthenticateRequest(t.Context(), func(ctx context.Context) (context.Context, error) {
		return context.WithValue(ctx, fixtureKey{}, "synthetic-private"), nil
	},
		func(ctx context.Context) error {
			d, e := b.AuthorizeOperation(ctx, "read")
			if d != Deny || e != nil || VerifyDelegation(used, r, want, "read", nil, testingDestination) {
				t.Fatal("trust exceeded remote denial or grant persisted")
			}
			return nil
		})
	if e != nil {
		t.Fatal(e)
	}
}

func TestTrustCannotProduceAllowAndNoFallback(t *testing.T) {
	c, auth, r := compFixture(t)
	b, e := NewComposedBoundary(c)
	if e != nil {
		t.Fatal(e)
	}
	_, alternative, _ := compFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	auth.fail.Store(true)
	if _, e := b.AuthenticateRequest(ctx, prepComp, nil); !errors.Is(e, ErrUnauthenticated) || r.calls.Load() != 0 || alternative.calls.Load() != 0 {
		t.Fatal("authentication fallback")
	}
	auth.fail.Store(false)
	r.operation = func(context.Context, Identity, Operation) (Decision, error) {
		return Allow, errors.New("unsanitized fixture")
	}
	_, e = b.AuthenticateRequest(ctx, prepComp, func(v context.Context) error {
		d, e := b.AuthorizeOperation(v, "read")
		if d != Unavailable || e != ErrUnavailable || r.calls.Load() != 1 {
			t.Fatal("invalid remote result or fallback")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
}
