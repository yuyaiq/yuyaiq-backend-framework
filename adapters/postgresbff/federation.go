package postgresbff

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

var _ bff.FederatedStore = (*Store)(nil)

func (s *Store) FederationReady() bool { return len(s.cfg.FederationIndexKey.Reveal()) >= 32 }

func (s *Store) index(parts ...string) []byte {
	h := hmac.New(sha256.New, []byte(s.cfg.FederationIndexKey.Reveal()))
	data, _ := json.Marshal(append([]string{"yuyaiq.bff.federation-index.v1", s.realm}, parts...))
	defer clear(data)
	h.Write(data)
	return h.Sum(nil)
}

func (s *Store) federatedKeys(ref bff.FederatedIdentity) (profile, sid, sub []byte) {
	return s.index("profile", ref.Issuer, ref.Client),
		s.index("sid", ref.Issuer, ref.Client, ref.SID.Reveal()),
		s.index("subject", ref.Issuer, ref.Client, ref.Subject.Reveal())
}

func federationRef(ref bff.FederatedIdentity) bool {
	return ref.Issuer != "" && len(ref.Issuer) <= 2048 && ref.Client != "" && len(ref.Client) <= 512 &&
		!ref.SID.Empty() && len(ref.SID.Reveal()) <= 512 && len(ref.Subject.Reveal()) <= 512
}

func (s *Store) ReplaceFederated(ctx context.Context, old, next string, v bff.Session, now time.Time, ref bff.FederatedIdentity) error {
	if !s.FederationReady() || !federationRef(ref) || ref.Issuer != v.Issuer || ref.Subject.Empty() || ref.Subject.Reveal() != v.Subject {
		return bff.ErrStore
	}
	return s.replace(ctx, old, next, v, &ref)
}

func (s *Store) allowFederated(ctx context.Context, t pgx.Tx, ref bff.FederatedIdentity) error {
	profile, sid, sub := s.federatedKeys(ref)
	var denied bool
	err := t.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ybf_bff_v1.federated_closed WHERE realm=$1 AND profile=$2 AND provider_sid=$3)
	 OR EXISTS(SELECT 1 FROM ybf_bff_v1.federated_links WHERE realm=$1 AND profile=$2 AND provider_sid=$3 AND subject_key<>$4)`, s.realm, profile, sid, sub).Scan(&denied)
	if err != nil || denied {
		return bff.ErrStore
	}
	return nil
}

func (s *Store) insertFederated(ctx context.Context, t pgx.Tx, id string, ref bff.FederatedIdentity) error {
	p, sid, sub := s.federatedKeys(ref)
	_, e := t.Exec(ctx, `INSERT INTO ybf_bff_v1.federated_links (realm,logical,profile,provider_sid,subject_key,client_id) VALUES($1,$2,$3,$4,$5,$6)`, s.realm, digest(id), p, sid, sub, ref.Client)
	return e
}

func (s *Store) EndFederated(ctx context.Context, id, csrf string, now time.Time) (bff.FederatedClosure, error) {
	if !s.FederationReady() {
		return bff.FederatedClosure{}, bff.ErrStore
	}
	return s.end(ctx, id, csrf, true)
}

func (s *Store) InvalidateFederated(ctx context.Context, ref bff.FederatedIdentity, eventID oauthclient.Secret) error {
	if !s.FederationReady() || !federationRef(ref) || eventID.Empty() || len(eventID.Reveal()) > 512 {
		return bff.ErrStore
	}
	profile, sid, sub := s.federatedKeys(ref)
	jti := s.index("event", ref.Issuer, ref.Client, eventID.Reveal())
	return s.tx(ctx, func(ctx context.Context, t pgx.Tx, _ time.Time) error {
		var previous, previousSub []byte
		e := t.QueryRow(ctx, `SELECT provider_sid,subject_key FROM ybf_bff_v1.federated_events WHERE realm=$1 AND profile=$2 AND event_id=$3`, s.realm, profile, jti).Scan(&previous, &previousSub)
		if e == nil {
			if !bytes.Equal(previous, sid) || !bytes.Equal(previousSub, sub) {
				return bff.ErrStore
			}
			return nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return e
		}
		if !ref.Subject.Empty() {
			var different bool
			e = t.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ybf_bff_v1.federated_links WHERE realm=$1 AND profile=$2 AND provider_sid=$3 AND subject_key<>$4)`, s.realm, profile, sid, sub).Scan(&different)
			if e != nil || different {
				return bff.ErrStore
			}
		}
		if _, e = t.Exec(ctx, `INSERT INTO ybf_bff_v1.federated_events VALUES($1,$2,$3,$4,$5)`, s.realm, profile, jti, sid, sub); e != nil {
			return e
		}
		if _, e = t.Exec(ctx, `INSERT INTO ybf_bff_v1.federated_closed VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, s.realm, profile, sid); e != nil {
			return e
		}
		_, e = t.Exec(ctx, `DELETE FROM ybf_bff_v1.sessions s USING ybf_bff_v1.federated_links l WHERE s.realm=$1 AND s.realm=l.realm AND s.logical=l.logical AND l.profile=$2 AND l.provider_sid=$3`, s.realm, profile, sid)
		return e
	})
}

// Check the blinded key marker while holding the epoch lock. A mismatched
// replica must not miss the other replicas' correlation or closure markers.
func (s *Store) verifyFederationKey(ctx context.Context, t pgx.Tx) error {
	var stored []byte
	want := s.index("key-check")
	err := t.QueryRow(ctx, "SELECT key_check FROM ybf_bff_v1.federated_realms WHERE realm=$1", s.realm).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = t.Exec(ctx, "INSERT INTO ybf_bff_v1.federated_realms VALUES($1,$2)", s.realm, want)
		return err
	}
	if err != nil || !hmac.Equal(stored, want) {
		return bff.ErrStore
	}
	return nil
}
