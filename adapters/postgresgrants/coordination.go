package postgresgrants

import (
	"context"
	"errors"
	"strings"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

// FenceInterrupted is an opt-in, explicitly authorized recovery command for
// one observed attempt. Obtain expected from an authorized, admitted Load.
// The caller must separately authorize the recovery action, not just access
// to the grant. It never acts on a timer, dispatches OAuth or returns tokens.
//
// A durable Prepared state has not admitted a dispatch: cancelling it fences
// the former owner before any later explicit attempt. A DispatchArmed state
// might have reached the provider: quarantine it without reusing the credential.
// Quarantine cannot recall a request already admitted at the provider boundary.
// A successful write confirms only this local transition. On uncertainty, use
// Reconcile for id; never replay the command or perform a refresh on that basis.
func (s *Store) FenceInterrupted(ctx context.Context, key oauth.GrantKey, expected lifecycle.Guard, id lifecycle.MutationID) (lifecycle.WriteOutcome, error) {
	t, err := s.scope(ctx, key)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	if !mutation.MatchString(string(id)) || strings.HasPrefix(string(id), "r1-") || string(id) == expected.Attempt {
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	old, err := s.read(ctx, t)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	if old.cp.Guard != expected {
		return lifecycle.WriteRejected, lifecycle.ErrConflict
	}
	var event lifecycle.Event
	var material []byte
	switch old.cp.State {
	case lifecycle.Prepared:
		event, material = lifecycle.CancelPrepared, old.rawEnvelope
	case lifecycle.DispatchArmed:
		event, material = lifecycle.UncertainDispatch, []byte{}
	default:
		return lifecycle.WriteRejected, lifecycle.ErrInvalidState
	}
	previous, err := custody.Recover(ctx, s.verify, s.codec, key, t.resource, old.cp, old.rawEnvelope)
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	next, err := previous.Grant.Advance(lifecycle.Change{Expected: expected, Event: event}, time.Now())
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	if err = custody.Require(ctx, s.verify, custody.Describe(key, old.cp, old.rawEnvelope)); err != nil {
		return lifecycle.WriteRejected, err
	}
	if err = s.checkCurrent(ctx, t, old); err != nil {
		return lifecycle.WriteRejected, err // no write started
	}
	_, err = s.recordTransition(ctx, t, old, next, material, id, "")
	if errors.Is(err, lifecycle.ErrUncertain) {
		return lifecycle.WriteUncertain, err
	}
	if err != nil {
		return lifecycle.WriteRejected, err
	}
	return lifecycle.WriteCommitted, nil
}
