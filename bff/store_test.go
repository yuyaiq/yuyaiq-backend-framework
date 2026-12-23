package bff

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

func TestLabMemoryAtomicityAndDeadlines(t *testing.T) {
	m, err := NewLabMemory(3)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	now := time.Now()
	proof := oauthclient.NewSecret("fixture-correlation")
	if err = m.Begin(ctx, "s1", Transaction{BrowserProof: proof, Until: now.Add(time.Second)}, now); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if _, e := m.Take(ctx, "s1", proof.Reveal(), now); e == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("transaction consumption not atomic")
	}
	if m.Begin(ctx, "expired", Transaction{BrowserProof: proof, Until: now.Add(time.Second)}, now) != nil {
		t.Fatal("begin")
	}
	if _, e := m.Take(ctx, "expired", proof.Reveal(), now.Add(time.Second)); e == nil {
		t.Fatal("expired transaction")
	}
	s := Session{CSRF: proof, Absolute: now.Add(5 * time.Second), IdleExpiry: now.Add(2 * time.Second), AccessExpiry: now.Add(4 * time.Second), Rotated: now, SealedAccess: []byte("synthetic protected bytes")}
	if m.Replace(ctx, "", "old", s, now) != nil {
		t.Fatal("replace")
	}
	if _, _, e := m.Use(ctx, "old", "fresh", now.Add(time.Second), 2*time.Second, time.Second); e != nil {
		t.Fatal("rotate")
	}
	if m.Replace(ctx, "old", "stale-callback", s, now.Add(time.Second)) == nil {
		t.Fatal("stale transaction replaced an already rotated session")
	}
	if _, _, e := m.Use(ctx, "old", "other", now.Add(time.Second), time.Second, 0); e == nil {
		t.Fatal("old handle usable")
	}
	if _, e := m.End(ctx, "fresh", "invalid", now.Add(time.Second)); e == nil {
		t.Fatal("wrong proof closed session")
	}
	if _, _, e := m.Use(ctx, "fresh", "unused", now.Add(3*time.Second), time.Second, 0); e == nil {
		t.Fatal("exact idle boundary accepted")
	}
	s.IdleExpiry = now.Add(10 * time.Second)
	if m.Replace(ctx, "", "other", s, now) != nil {
		t.Fatal("replace")
	}
	if _, _, e := m.Use(ctx, "other", "unused", now.Add(4*time.Second), time.Second, 0); e == nil {
		t.Fatal("exact token boundary accepted")
	}
	s.AccessExpiry = now.Add(11 * time.Second)
	if m.Replace(ctx, "", "absolute", s, now) != nil {
		t.Fatal("replace")
	}
	if _, _, e := m.Use(ctx, "absolute", "unused", now.Add(5*time.Second), time.Second, 0); e == nil {
		t.Fatal("exact absolute boundary accepted")
	}

}
