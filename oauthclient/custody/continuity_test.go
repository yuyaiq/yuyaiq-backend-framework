package custody

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

func TestContinuityFailsClosed(t *testing.T) {
	k := oauth.GrantKey{Tenant: "1", Namespace: "scope", Principal: "principal", GrantID: "grant"}
	cp := lifecycle.Checkpoint{State: lifecycle.Active, Guard: lifecycle.Guard{Version: 1, Generation: 1, Fence: 1}, RetainUntil: time.Now()}
	s := Describe(k, cp, []byte("synthetic-cipher"))
	for name, v := range map[string]VerifyContinuity{
		"absent":      nil,
		"negative":    func(context.Context, Snapshot) (bool, error) { return false, nil },
		"unavailable": func(context.Context, Snapshot) (bool, error) { return false, errors.New("synthetic private detail") },
		"ambiguous":   func(context.Context, Snapshot) (bool, error) { return true, errors.New("synthetic partial reply") },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Recover(context.Background(), v, nil, k, "", cp, []byte("synthetic-cipher")); err != lifecycle.ErrReauthorize {
				t.Fatal(err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	v := VerifyContinuity(func(context.Context, Snapshot) (bool, error) { cancel(); return true, nil })
	if e := Require(ctx, v, s); e != lifecycle.ErrReauthorize {
		t.Fatal(e)
	}
}
func TestExactStateAssertionNotSecretOutput(t *testing.T) {
	k := oauth.GrantKey{Tenant: "11", Namespace: "scope", Principal: "principal", GrantID: "fixture"}
	cp := lifecycle.Checkpoint{State: lifecycle.Active, Guard: lifecycle.Guard{Version: 1, Generation: 1, Fence: 1}, RetainUntil: time.Now()}
	a := Describe(k, cp, []byte("cipher"))
	cp.RetainUntil = cp.RetainUntil.In(time.FixedZone("offset", -18000))
	b := Describe(k, cp, []byte("cipher"))
	if d := a.Digest(); d != b.Digest() || d == ([32]byte{}) || d == Describe(k, cp, []byte("other")).Digest() {
		t.Fatal("digest invariant")
	}
	cp.Guard.Version++
	if a.Digest() == Describe(k, cp, []byte("cipher")).Digest() {
		t.Fatal("guard ignored")
	}
	k.GrantID = "different"
	if b.Digest() == Describe(k, cp, []byte("cipher")).Digest() {
		t.Fatal("key ignored")
	}
	if raw, e := json.Marshal(a); e != nil || string(raw) != "null" {
		t.Fatal("snapshot serialized")
	}
}
