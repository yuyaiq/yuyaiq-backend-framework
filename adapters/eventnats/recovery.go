package eventnats

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

var (
	ErrRecoveryPolicy    = errors.New("broker stream does not preserve recoverable events")
	ErrRecoveryReference = errors.New("recovery reference is missing, invalid, or points at a different stream instance")
)

// RecoveryWindow is an operator snapshot of a single-tenant stream.
// Persist Created independently at provisioning. Never infer it from an
// old stream name or from an advisory after a failure.
type RecoveryWindow struct {
	Created     time.Time
	First, Last uint64
}

// RecoveryPin is tied to the provisioned stream incarnation and one exact
// message. It may be persisted without duplicating the payload.
type RecoveryPin struct {
	Created   time.Time
	Sequence  uint64
	Reference string
}

// brokerReference includes immutable wire bytes and server insert time, not
// only the stream name and sequence, which may be reused after recreation.
func brokerReference(stream string, seq uint64, timestamp time.Time, wire []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s:%d:%s\n", len(stream), stream, seq, timestamp.UTC().Format(time.RFC3339Nano))
	_, _ = h.Write(wire)
	return stream + ":" + hex.EncodeToString(h.Sum(nil))
}

func (c *Client) recoveryStream(ctx context.Context) (jetstream.Stream, *jetstream.StreamInfo, error) {
	nc, err := c.connection(ctx)
	if err != nil {
		return nil, nil, err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	st, err := js.Stream(ctx, c.cfg.Stream)
	if err != nil {
		return nil, nil, c.interrupted(ctx)
	}
	i := st.CachedInfo()
	if i == nil || i.Created.IsZero() {
		return nil, nil, ErrRecoveryReference
	}
	if !c.recoveryPolicy(i.Config) || i.State.NumDeleted != 0 {
		return nil, nil, ErrRecoveryPolicy
	}
	return st, i, nil
}

func (c *Client) recoveryPolicy(s jetstream.StreamConfig) bool {
	// Any limit that silently evicts unread messages invalidates this profile.
	return s.Name == c.cfg.Stream && len(s.Subjects) == 1 && s.Subjects[0] == c.cfg.Subject &&
		s.Storage == jetstream.FileStorage && s.Retention == jetstream.LimitsPolicy &&
		s.Discard == jetstream.DiscardNew && s.MaxAge == 0 && s.MaxMsgs > 0 && s.MaxBytes > 0 &&
		s.MaxMsgSize > 0 && s.MaxMsgSize <= MaxMessage+8192 &&
		(s.MaxMsgsPerSubject <= 0 || s.DiscardNewPerSubject) && s.DenyDelete && s.DenyPurge &&
		!s.AllowRollup && !s.AllowMsgTTL && !s.NoAck && s.Mirror == nil && len(s.Sources) == 0
}

// RecoveryBounds determines a bounded scan range without consumer state or
// advisories. Supply the previously recorded creation timestamp to protect
// against a deleted/recreated stream, even if it has the same name.
func (c *Client) RecoveryBounds(ctx context.Context, created time.Time) (RecoveryWindow, error) {
	if created.IsZero() || c.cfg.Consumer != "" {
		return RecoveryWindow{}, ErrRecoveryReference
	}
	op, done, err := c.start(ctx)
	if err != nil {
		return RecoveryWindow{}, err
	}
	defer done()
	_, i, err := c.recoveryStream(op)
	if err != nil {
		return RecoveryWindow{}, err
	}
	if !created.Equal(i.Created) {
		return RecoveryWindow{}, ErrRecoveryReference
	}
	return RecoveryWindow{i.Created, i.State.FirstSeq, i.State.LastSeq}, nil
}

// ReadRecovery reads one original message, never ACKs or publishes. A caller
// must supply an authorized DB consumer scope before invoking this method.
// A stored Reference is checked byte-for-byte; leave it blank only while
// first enumerating a deployment-pinned generation. The operator identity
// needs STREAM.INFO and STREAM.MSG.GET for exactly this stream.
func (c *Client) ReadRecovery(ctx context.Context, pin RecoveryPin) (RecoveryPin, Delivery, error) {
	fail := func(err error) (RecoveryPin, Delivery, error) { return RecoveryPin{}, Delivery{}, err }
	if c.cfg.Consumer != "" || pin.Created.IsZero() || pin.Sequence == 0 {
		return fail(ErrRecoveryReference)
	}
	op, done, err := c.start(ctx)
	if err != nil {
		return fail(err)
	}
	defer done()
	st, i, err := c.recoveryStream(op)
	if err != nil {
		return fail(err)
	}
	if !pin.Created.Equal(i.Created) || pin.Sequence < i.State.FirstSeq || pin.Sequence > i.State.LastSeq {
		return fail(ErrRecoveryReference)
	}
	m, err := st.GetMsg(op, pin.Sequence)
	if errors.Is(err, jetstream.ErrMsgNotFound) {
		return fail(ErrRecoveryReference)
	}
	if err != nil {
		return fail(c.interrupted(op))
	}
	if m.Sequence != pin.Sequence || m.Subject != c.cfg.Subject || m.Time.IsZero() {
		return fail(ErrRecoveryReference)
	}
	// Revalidate policy and generation across the get to reject a recreation
	// or configuration change between the two requests.
	after, err := st.Info(op)
	if err != nil {
		return fail(c.interrupted(op))
	}
	if !pin.Created.Equal(after.Created) {
		return fail(ErrRecoveryReference)
	}
	if !c.recoveryPolicy(after.Config) || after.State.NumDeleted != 0 {
		return fail(ErrRecoveryPolicy)
	}
	ref := brokerReference(c.cfg.Stream, m.Sequence, m.Time, m.Data)
	if pin.Reference != "" && pin.Reference != ref {
		return fail(ErrRecoveryReference)
	}
	pin.Reference = ref
	wire := m.Data
	if len(wire) > MaxMessage {
		wire = nil
	}
	return pin, Delivery{Wire: wire, Reference: ref}, nil
}
