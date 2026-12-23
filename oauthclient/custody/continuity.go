package custody

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

// Snapshot is an assertion target, not evidence. It includes both state and
// ciphertext identity; none of its fields should be logged. Only pass it to
// the independently trusted verifier wired by the consuming application.
type Snapshot struct {
	Key              oauth.GrantKey
	Checkpoint       lifecycle.Checkpoint
	CiphertextSHA256 [32]byte
}

func (Snapshot) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[grant continuity snapshot]")) }
func (Snapshot) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
func (Snapshot) LogValue() slog.Value         { return slog.StringValue("[grant continuity snapshot]") }

// VerifyContinuity must establish that this exact snapshot is current using
// trusted evidence independent of the restored store. true,nil is an explicit
// attestation; nil verifier, false and all errors deny. Its implementation
// must not simply echo values from the restored database or its audit table.
// This attests local state only, never token validity at an OAuth provider.
type VerifyContinuity func(context.Context, Snapshot) (bool, error)

func Describe(key oauth.GrantKey, cp lifecycle.Checkpoint, ciphertext []byte) Snapshot {
	cp.RetainUntil = cp.RetainUntil.UTC()
	return Snapshot{key, cp, sha256.Sum256(ciphertext)}
}

// Digest is for exact matching by an independently trusted consumer. A
// matching digest does not by itself prove authority or freshness.
func (s Snapshot) Digest() [32]byte {
	type snapshotData Snapshot
	raw, _ := json.Marshal(struct {
		Domain string
		Target snapshotData
	}{"ybf-grant-continuity-v1", snapshotData(s)})
	return sha256.Sum256(raw)
}

func Require(ctx context.Context, v VerifyContinuity, s Snapshot) error {
	if ctx == nil || ctx.Err() != nil || v == nil {
		return lifecycle.ErrReauthorize
	}
	ok, err := v(ctx, s)
	if !ok || err != nil || ctx.Err() != nil {
		return lifecycle.ErrReauthorize
	}
	return nil
}

// Recover checks continuity before parsing the envelope or contacting a key
// service. Authorization for the key and resource must already be established
// by the adapter. Non-operational records can never resurrect on recovery.
func Recover(ctx context.Context, v VerifyContinuity, c *oauth.BoundGrantCodec, key oauth.GrantKey, resource string, cp lifecycle.Checkpoint, raw []byte) (lifecycle.Record, error) {
	if err := Require(ctx, v, Describe(key, cp, raw)); err != nil {
		return lifecycle.Record{}, err
	}
	return restoreVerified(ctx, c, key, resource, cp, raw)
}

func restoreVerified(ctx context.Context, c *oauth.BoundGrantCodec, key oauth.GrantKey, resource string, cp lifecycle.Checkpoint, raw []byte) (lifecycle.Record, error) {
	var proven oauth.BoundGrant
	var envelope oauth.GrantEnvelope
	if cp.State == lifecycle.Active || cp.State == lifecycle.Prepared || cp.State == lifecycle.DispatchArmed {
		if c == nil {
			return lifecycle.Record{}, lifecycle.ErrCustody
		}
		var err error
		envelope, err = oauth.NewGrantEnvelope(raw)
		if err != nil {
			return lifecycle.Record{}, err
		}
		proven, err = c.Open(ctx, key, resource, cp.Guard.Generation, envelope)
		if err != nil {
			return lifecycle.Record{}, err
		}
	} else if len(raw) != 0 {
		return lifecycle.Record{}, lifecycle.ErrInvalidState
	}
	g, err := lifecycle.Restore(key, cp, proven)
	if err != nil {
		return lifecycle.Record{}, err
	}
	return lifecycle.Record{Grant: g, Envelope: envelope}, nil
}
