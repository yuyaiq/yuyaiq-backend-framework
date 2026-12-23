package postgresgrants

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

// Refresh owns one explicitly requested attempt against the authoritative writer. id is unique per grant
// and reserved to the authorized consumer; the final receipt uses that exact
// ID. Rejecting or losing an acknowledgement cannot authorize resubmission.
// This method never resumes an attempt from a recovered Prepared/Armed row.
// No recovered-state continuity is inferred from a local write or receipt.
func (s *Store) Refresh(ctx context.Context, key oauth.GrantKey, id lifecycle.MutationID, scopes []string) (oauth.Secret, error) {
	t, e := s.scope(ctx, key)
	if e != nil {
		return oauth.Secret{}, e
	}
	if !mutation.MatchString(string(id)) || len(id) > 100 {
		return oauth.Secret{}, lifecycle.ErrInvalidState
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	old, e := s.read(ctx, t)
	if e != nil {
		return oauth.Secret{}, e
	}
	if old.cp.State != lifecycle.Active {
		return oauth.Secret{}, lifecycle.ErrReauthorize
	}
	anchor := custody.Describe(key, old.cp, old.rawEnvelope)
	if e = custody.Require(ctx, s.verify, anchor); e != nil {
		return oauth.Secret{}, e
	}
	envelope, e := oauth.NewGrantEnvelope(old.rawEnvelope)
	if e != nil {
		return oauth.Secret{}, e
	}
	previous, e := s.codec.Open(ctx, key, t.resource, old.cp.Guard.Generation, envelope)
	if e != nil {
		return oauth.Secret{}, e
	}
	recovered, e := lifecycle.Restore(key, old.cp, previous)
	if e != nil {
		return oauth.Secret{}, e
	}
	prepared, e := recovered.Advance(lifecycle.Change{Expected: old.cp.Guard, Event: lifecycle.Prepare, Attempt: string(id)}, time.Now())
	if e != nil {
		return oauth.Secret{}, e
	}
	pr, e := s.recordTransition(ctx, t, old, prepared, old.rawEnvelope, scopedMutation(id, "prepare"), id)
	if e != nil {
		return oauth.Secret{}, e
	}
	armed, e := prepared.Advance(lifecycle.Change{Expected: pr.cp.Guard, Event: lifecycle.ArmDispatch}, time.Now())
	if e != nil {
		return oauth.Secret{}, e
	}
	ar, e := s.recordTransition(ctx, t, pr, armed, pr.rawEnvelope, scopedMutation(id, "arm"), "")
	if e != nil {
		return oauth.Secret{}, e
	}
	// This is the live owner's confirmed arm on a previously admitted snapshot,
	// not permission to recover an arm from a snapshot or another process.
	if e = custody.Require(ctx, s.verify, anchor); e != nil {
		return oauth.Secret{}, e
	}
	// Observe the armed row after any potentially slow continuity check.
	// This fences other local writers, not a request already admitted remotely.
	if e = s.checkCurrent(ctx, t, ar); e != nil {
		return oauth.Secret{}, e
	}
	callbackReached := false
	at, e := s.codec.RefreshAndCommit(ctx, previous, scopes, func(ctx context.Context, successor oauth.BoundGrant) error {
		callbackReached = true
		if e := custody.Require(ctx, s.verify, anchor); e != nil {
			return e
		}
		next, e := armed.Advance(lifecycle.Change{Expected: ar.cp.Guard, Event: lifecycle.ConfirmedRefresh, Successor: successor}, time.Now())
		if e != nil {
			return e
		}
		protected, e := s.codec.Seal(ctx, successor)
		if e != nil {
			return e
		}
		// Causal closure: no key, guard, or successor is caller supplied. CAS
		// checks the exact armed bytes and publishes the receipt atomically.
		latest, e := s.recordTransition(ctx, t, ar, next, protected.Ciphertext(), id, "")
		if e != nil {
			return e
		}
		return s.checkCurrent(ctx, t, latest)
	})
	if e == nil {
		return at, nil
	}
	// Do not overwrite a possibly committed successor, or un-fence an attempt
	// if provider response succeeded but persistence/custody failed.
	if callbackReached {
		return oauth.Secret{}, e
	}
	ev := lifecycle.UncertainDispatch
	var f oauth.Failure
	if errors.As(e, &f) {
		switch f.Outcome() {
		case oauth.NotDispatched:
			ev = lifecycle.ConfirmedNotDispatched
		case oauth.ProviderRejected:
			ev = lifecycle.TerminalRejection
		}
	}
	next, advance := armed.Advance(lifecycle.Change{Expected: ar.cp.Guard, Event: ev}, time.Now())
	if advance != nil {
		return oauth.Secret{}, e
	}
	raw := []byte{}
	if ev == lifecycle.ConfirmedNotDispatched {
		raw = ar.rawEnvelope
	}
	// On cancellation or any failure to persist the conservative outcome the
	// already confirmed arm remains non-operational; it can never be replayed.
	if _, err := s.recordTransition(ctx, t, ar, next, raw, scopedMutation(id, "failure"), ""); err != nil {
		return oauth.Secret{}, lifecycle.ErrUncertain
	}
	return oauth.Secret{}, e
}
func scopedMutation(id lifecycle.MutationID, step string) lifecycle.MutationID {
	return lifecycle.MutationID("r1-" + step + "-" + string(id))
}

func (s *Store) checkCurrent(ctx context.Context, t target, want row) error {
	now, e := s.read(ctx, t)
	if e != nil {
		return lifecycle.ErrUncertain
	}
	if !bytes.Equal(now.rawCP, want.rawCP) || !bytes.Equal(now.rawEnvelope, want.rawEnvelope) {
		return lifecycle.ErrConflict
	}
	resource, e := s.authorize(ctx, t.key)
	if e != nil || ctx.Err() != nil || resource != t.resource {
		return lifecycle.ErrUnauthorized
	}
	return nil
}

func (s *Store) recordTransition(ctx context.Context, t target, old row, next lifecycle.Grant, raw []byte, mutation, unused lifecycle.MutationID) (row, error) {
	cp := next.Checkpoint()
	b, e := encode(cp)
	if e != nil {
		return row{}, lifecycle.ErrInvalidState
	}
	e = s.tx(ctx, t, false, func(ctx context.Context, tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "UPDATE ybf_grants.grant_state SET checkpoint=$5,envelope=$6"+where+" AND checkpoint=$7 AND envelope=$8", append(t.args(), b, raw, old.rawCP, old.rawEnvelope)...)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return lifecycle.ErrConflict
		}
		if unused != "" {
			var present bool
			e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM ybf_grants.receipt"+where+" AND mutation=$5)", append(t.args(), string(unused))...).Scan(&present)
			if e != nil {
				return e
			}
			if present {
				return lifecycle.ErrConflict
			}
		}
		return receipt(ctx, tx, t, mutation, custody.Describe(t.key, cp, raw).Digest())
	})
	if e != nil {
		return row{}, sanitized(ctx, e)
	}
	return row{rawCP: b, rawEnvelope: raw, cp: cp}, nil
}
