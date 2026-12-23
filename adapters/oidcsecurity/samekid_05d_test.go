package oidcsecurity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/adapters/oidcsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

// An issuer may replace the public material while using the same key identifier.
// This test records the current availability contract; it does not change the
// cache or treat a failed signature as permission to refresh the JWKS.
func Test05DSameKIDRotationRefreshesAfterSnapshotExpiry(t *testing.T) {
	keys := getIntegrationKeys(t)
	old := keys[0]
	rotated := keys[1]
	rotated.id = old.id
	issuer := newIntegrationProvider(t, old)
	cfg := integrationConfig(issuer)
	cfg.KeyTTL = time.Second
	a, err := oidcsecurity.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	authenticate := func(token string) (security.Identity, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		ctx, err := oidcsecurity.WithBearerEvidence(ctx, token)
		if err != nil {
			return security.Identity{}, err
		}
		return a.Authenticate(ctx)
	}
	oldToken := integrationToken(t, old, issuer.issuer, "migration-subject", "external-lab", "human")
	newToken := integrationToken(t, rotated, issuer.issuer, "migration-subject", "external-lab", "human")
	want, err := authenticate(oldToken)
	if err != nil {
		t.Fatalf("initial keyset did not validate the issuer token: %v", err)
	}
	if want.Subject() != (security.SubjectKey{Authority: issuer.issuer, Subject: "migration-subject"}) || want.ExternalTenant() != "external-lab" || want.Kind() != security.Human {
		t.Fatal("initial canonical identity differs from the fixture")
	}
	primed := time.Now()
	if issuer.requests.Load() != 1 {
		t.Fatal("expected exactly one initial JWKS fetch")
	}

	issuer.key.Store(&rotated)
	if got, e := authenticate(newToken); !errors.Is(e, security.ErrUnauthenticated) || got != (security.Identity{}) {
		t.Fatalf("replacement token should fail closed against the still-fresh snapshot: %v", e)
	}
	if issuer.requests.Load() != 1 {
		t.Fatal("a signature verification failure must not force a refresh")
	}

	// The cache was populated before the initial Authenticate returned.
	// Waiting until that upper-bound timestamp plus TTL proves expiration.
	timer := time.NewTimer(time.Until(primed.Add(cfg.KeyTTL + 15*time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-t.Context().Done():
		t.Fatal("deadline before the expected snapshot expiry")
	}
	if got, e := authenticate(newToken); e != nil || got != want {
		t.Fatalf("replacement key did not restore authentication after one refresh: %v", e)
	}
	if got, e := authenticate(oldToken); !errors.Is(e, security.ErrUnauthenticated) || got != (security.Identity{}) {
		t.Fatalf("retired key should no longer admit authentication: %v", e)
	}
	if issuer.requests.Load() != 2 {
		t.Fatalf("expected one refresh after expiry, got %d total JWKS fetches", issuer.requests.Load())
	}
	t.Log("same identifier, replaced key: newly signed tokens rejected until snapshot expiry; fails closed, then validates with one refresh and rejects retired key")
}
