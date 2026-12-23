package lifecycle

import (
	"errors"
	"math"
	"testing"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

var clock = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

func fixtureGrant(state State) Grant {
	m := oauth.GrantMetadata{
		Key:       oauth.GrantKey{Tenant: "t", Principal: "p", Namespace: "users", GrantID: "g"},
		ProfileID: "profile", Issuer: "https://issuer.fixture.example", ClientID: "fixture",
		ConfigID: "cfg", PolicyID: "policy", Resource: "https://resource.fixture.example/",
		OriginalAuthority: []string{"read", "write"}, EffectiveScopes: []string{"read"}, Generation: 1,
	}
	g := Grant{meta: m, state: state, guard: Guard{Version: 4, Generation: 1, Fence: 2}, retainUntil: clock, indeterminate: state == Quarantined}
	if state == Prepared || state == DispatchArmed || state == Quarantined {
		g.guard.Attempt = "fixture-attempt"
	}
	return g
}

func Test05E03AStateMatrix(t *testing.T) {
	transitions := []struct {
		name    string
		start   State
		event   Event
		end     State
		release bool
	}{
		{"reserve", Active, Prepare, Prepared, false}, {"cancel_before_arm", Prepared, CancelPrepared, Active, true},
		{"arm_once", Prepared, ArmDispatch, DispatchArmed, false}, {"proved_no_dispatch", DispatchArmed, ConfirmedNotDispatched, Active, true},
		{"terminal", DispatchArmed, TerminalRejection, ReauthorizationRequired, true}, {"uncertain", DispatchArmed, UncertainDispatch, Quarantined, false},
		{"invalidate_active", Active, Invalidate, Disabled, true}, {"invalidate_prepared", Prepared, Invalidate, Disabled, true},
		{"invalidate_armed", DispatchArmed, Invalidate, Disabled, true}, {"invalidate_quarantined", Quarantined, Invalidate, Disabled, true},
		{"invalidate_reauthorization", ReauthorizationRequired, Invalidate, Disabled, true},
		{"acknowledge", Disabled, AcknowledgeRevocation, RevocationAcknowledged, false},
		{"retire_disabled", Disabled, Retire, Tombstone, true}, {"retire_quarantined", Quarantined, Retire, Tombstone, true},
		{"retire_rejected", ReauthorizationRequired, Retire, Tombstone, true}, {"retire_acknowledged", RevocationAcknowledged, Retire, Tombstone, true},
	}
	allowed := map[[2]uint8]bool{}
	for _, tc := range transitions {
		allowed[[2]uint8{uint8(tc.start), uint8(tc.event)}] = true
		t.Run(tc.name, func(t *testing.T) {
			g := fixtureGrant(tc.start)
			ch := Change{Expected: g.Guard(), Event: tc.event}
			if tc.event == Prepare {
				ch.Attempt = "fresh-attempt"
			}
			out, err := g.Advance(ch, clock)
			if err != nil || out.State() != tc.end || out.Guard().Version != g.Guard().Version+1 || out.Guard().Generation != g.Guard().Generation {
				t.Fatalf("invalid transition: %v", err)
			}
			if tc.release && (out.Guard().Attempt != "" || out.Guard().Fence <= g.Guard().Fence) {
				t.Fatal("not fenced")
			}
			if tc.event == UncertainDispatch && out.Guard().Attempt != g.Guard().Attempt {
				t.Fatal("reconciliation identity lost")
			}
			if tc.end == Tombstone && (out.Metadata().Issuer != "" || len(out.Metadata().EffectiveScopes) != 0 || out.Metadata().Key != g.Metadata().Key) {
				t.Fatal("unexpected tombstone metadata")
			}
		})
	}
	t.Run("deny_every_unlisted_pair", func(t *testing.T) {
		for state := Active; state <= Tombstone; state++ {
			for event := Prepare; event <= Retire; event++ {
				if allowed[[2]uint8{uint8(state), uint8(event)}] {
					continue
				}
				g := fixtureGrant(state)
				ch := Change{Expected: g.Guard(), Event: event}
				if event == Prepare {
					ch.Attempt = "another-owner"
				}
				if _, err := g.Advance(ch, clock.Add(48*time.Hour)); err == nil {
					t.Fatalf("unexpected pair %d/%d", state, event)
				}
			}
		}
	})
}

func Test05E03AGuards(t *testing.T) {
	g := fixtureGrant(DispatchArmed)
	for _, tc := range []struct {
		name   string
		mutate func(*Guard)
	}{
		{"attempt", func(v *Guard) { v.Attempt = "other" }},
		{"version", func(v *Guard) { v.Version-- }},
		{"generation", func(v *Guard) { v.Generation++ }},
		{"fence", func(v *Guard) { v.Fence-- }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := g.Guard()
			tc.mutate(&x)
			if _, err := g.Advance(Change{Expected: x, Event: TerminalRejection}, clock); !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
		})
	}
	t.Run("late_owner_fenced_after_invalidation", func(t *testing.T) {
		dis, err := g.Advance(Change{Expected: g.Guard(), Event: Invalidate}, clock)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dis.Advance(Change{Expected: g.Guard(), Event: ConfirmedNotDispatched}, clock); !errors.Is(err, ErrConflict) {
			t.Fatal(err)
		}
	})
	t.Run("disabling_uncertain_grant_does_not_allow_revocation_reuse", func(t *testing.T) {
		for _, state := range []State{DispatchArmed, Quarantined} {
			q := fixtureGrant(state)
			d, err := q.Advance(Change{Expected: q.Guard(), Event: Invalidate}, clock)
			if err != nil || !d.Checkpoint().Indeterminate {
				t.Fatal("uncertainty discarded")
			}
			reopened, err := Restore(d.Metadata().Key, d.Checkpoint(), oauth.BoundGrant{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := reopened.Advance(Change{Expected: reopened.Guard(), Event: AcknowledgeRevocation}, clock); !errors.Is(err, ErrInvalidState) {
				t.Fatal(err)
			}
		}
	})
	t.Run("no_retire_without_authorized_time", func(t *testing.T) {
		d := fixtureGrant(Disabled)
		if _, err := d.Advance(Change{Expected: d.Guard(), Event: Retire}, clock.Add(-time.Second)); !errors.Is(err, ErrInvalidState) {
			t.Fatal(err)
		}
	})
	t.Run("version_and_fence_overflow_fail_closed", func(t *testing.T) {
		for _, v := range []Guard{{Version: math.MaxUint64, Generation: 1, Fence: 1}, {Version: 1, Generation: 1, Fence: math.MaxUint64}} {
			a := fixtureGrant(Active)
			a.guard = v
			if _, err := a.Advance(Change{Expected: v, Event: Prepare, Attempt: "next"}, clock); !errors.Is(err, ErrInvalidState) {
				t.Fatal(err)
			}
		}
	})
	t.Run("synthetic_successor_transition", func(t *testing.T) {
		ch := Change{Expected: g.Guard(), Event: ConfirmedRefresh}
		if _, err := g.Advance(ch, clock); !errors.Is(err, ErrProvenance) {
			t.Fatal("absent capability accepted")
		}
		meta := g.Metadata()
		meta.Generation++
		meta.ExpiresAt = clock.Add(time.Second)
		out, err := g.advance(ch, clock, meta, true)
		if err != nil || out.State() != Active || out.Guard().Generation != 2 || out.Guard().Attempt != "" {
			t.Fatal(err)
		}
		if _, err := g.advance(ch, meta.ExpiresAt, meta, true); !errors.Is(err, ErrProvenance) {
			t.Fatal("expiry boundary accepted")
		}
		meta.OriginalAuthority = append(meta.OriginalAuthority, "expanded")
		if _, err := g.advance(ch, clock, meta, true); !errors.Is(err, ErrProvenance) {
			t.Fatal("expanded authority accepted")
		}
	})
}

func Test05E03ARestore(t *testing.T) {
	for _, st := range []struct {
		name  string
		state State
		valid bool
	}{
		{"active_requires_proof", Active, false}, {"prepared_requires_proof", Prepared, false}, {"armed_requires_proof", DispatchArmed, false},
		{"quarantined_without_material", Quarantined, true}, {"disabled_without_material", Disabled, true},
		{"tombstone_is_not_absence", Tombstone, true},
	} {
		t.Run(st.name, func(t *testing.T) {
			g := fixtureGrant(st.state)
			cp := g.Checkpoint()
			out, err := Restore(g.Metadata().Key, cp, oauth.BoundGrant{})
			if (err == nil) != st.valid || st.valid && out.State() != st.state {
				t.Fatal(err)
			}
			cp.Guard.Attempt = "inconsistent ^"
			if _, err := Restore(g.Metadata().Key, cp, oauth.BoundGrant{}); !errors.Is(err, ErrInvalidState) {
				t.Fatal(err)
			}
		})
	}
	if _, err := Register(oauth.BoundGrant{}, clock); !errors.Is(err, ErrProvenance) {
		t.Fatal(err)
	}
}
