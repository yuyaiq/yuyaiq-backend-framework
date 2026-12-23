package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestCausalCodecCommitGate(t *testing.T) {
	ctx := context.Background()
	f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, r *http.Request) {
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			response(200, `{"access_token":"fixture-initial","token_type":"Bearer","refresh_token":"fixture-old","scope":"read","expires_in":60}`)(w, r)
		case "refresh_token":
			response(200, `{"access_token":"fixture-ephemeral","token_type":"Bearer","scope":"read","expires_in":30}`)(w, r)
		default:
			t.Error("unexpected operation")
			w.WriteHeader(400)
		}
	})
	now := time.Now()
	f.o.now = func() time.Time { return now }
	p := newFixtureProtector(t)
	c := fixtureBoundCodec(t, f, p)
	other := fixtureBoundCodec(t, f, p)
	k := GrantKey{"tenant", "namespace", "principal", "grant"}
	g, _, e := c.Acquire(ctx, k, operationalCodeRequest(t, f.cfg, []string{"read"}, targetA))
	if e != nil {
		t.Fatal(e)
	}
	if a, e := other.RefreshAndCommit(ctx, g, nil, func(context.Context, BoundGrant) error { t.Fatal("foreign grant commit"); return nil }); e == nil || !a.Empty() || f.seen.Load() != 1 {
		t.Fatal("foreign bound grant dispatched")
	}
	denied := errors.New("synthetic commit not confirmed")
	if a, e := c.RefreshAndCommit(ctx, g, nil, func(_ context.Context, n BoundGrant) error {
		m, ok := n.Metadata()
		if !ok || m.Generation != 2 || m.Key != k || m.Resource != targetA {
			t.Fatal("wrong authority")
		}
		return denied
	}); e != denied || !a.Empty() {
		t.Fatal("AT escaped failed commit")
	}
	if a, e := c.RefreshAndCommit(ctx, g, nil, func(context.Context, BoundGrant) error {
		now = now.Add(time.Minute)
		return nil
	}); e == nil || !a.Empty() {
		t.Fatal("AT expired during persistence")
	}
}
