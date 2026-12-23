package valkeybff

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

type federatedEvent struct{ SID, Subject string }
type federatedLink struct {
	federatedEvent
	Client    string
	Revocable bool
}

func (s *Store) FederationReady() bool { return !s.cfg.FederationIndexKey.Empty() }
func (s *Store) index(parts ...string) string {
	h := hmac.New(sha256.New, []byte(s.cfg.FederationIndexKey.Reveal()))
	raw, _ := json.Marshal(append([]string{s.key, "federation-index"}, parts...))
	defer clear(raw)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func validRef(v bff.FederatedIdentity) bool {
	return v.Issuer != "" && len(v.Issuer) <= 2048 && v.Client != "" && len(v.Client) <= 512 &&
		!v.SID.Empty() && len(v.SID.Reveal()) <= 512 && len(v.Subject.Reveal()) <= 512
}
func (s *Store) event(ref bff.FederatedIdentity) federatedEvent {
	e := federatedEvent{SID: s.index("sid", ref.Issuer, ref.Client, ref.SID.Reveal())}
	if !ref.Subject.Empty() {
		e.Subject = s.index("subject", ref.Issuer, ref.Client, ref.Subject.Reveal())
	}
	return e
}
func (r *realm) allow(link *federatedLink) bool {
	if link == nil {
		return true
	}
	if r.Closed[link.SID] {
		return false
	}
	for _, v := range r.Sessions {
		if v.Link != nil && v.Link.SID == link.SID && v.Link.Subject != link.Subject {
			return false
		}
	}
	return true
}
func (s *Store) ReplaceFederated(ctx context.Context, old, next string, v bff.Session, _ time.Time, ref bff.FederatedIdentity) error {
	if !s.FederationReady() || !validRef(ref) || ref.Issuer != v.Issuer || ref.Subject.Empty() || ref.Subject.Reveal() != v.Subject {
		return bff.ErrStore
	}
	return s.replace(ctx, old, next, v, &federatedLink{s.event(ref), ref.Client, true})
}
func (s *Store) EndFederated(ctx context.Context, id, csrf string, _ time.Time) (bff.FederatedClosure, error) {
	if !s.FederationReady() {
		return bff.FederatedClosure{}, bff.ErrStore
	}
	return s.end(ctx, id, csrf, true)
}
func (s *Store) InvalidateFederated(ctx context.Context, ref bff.FederatedIdentity, jti oauthclient.Secret) error {
	if !s.FederationReady() || !validRef(ref) || jti.Empty() || len(jti.Reveal()) > 512 {
		return bff.ErrStore
	}
	id, e := s.index("event", ref.Issuer, ref.Client, jti.Reveal()), s.event(ref)
	return s.transact(ctx, false, func(_ context.Context, r *realm, _ time.Time) (time.Time, error) {
		if prior, ok := r.Events[id]; ok {
			if prior != e {
				return time.Time{}, bff.ErrStore
			}
			return time.Time{}, nil
		}
		if len(r.Events) >= maxMarkers || (!r.Closed[e.SID] && len(r.Closed) >= maxMarkers) {
			return time.Time{}, bff.ErrStore
		}
		for k, v := range r.Sessions {
			if v.Link != nil && v.Link.SID == e.SID {
				if e.Subject != "" && e.Subject != v.Link.Subject {
					return time.Time{}, bff.ErrStore
				}
				delete(r.Sessions, k)
			}
		}
		r.Events[id], r.Closed[e.SID] = e, true
		return time.Time{}, nil
	})
}
