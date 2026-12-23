package oauthclient

import (
	"context"
	"math"
)

// RefreshAndCommit is a trusted composition hook, not an application endpoint
// or an authorization/arming mechanism. Only call it from the owner of an
// exact, locally confirmed dispatch arm. The callback must confirm durability
// for that same attempt before it returns nil; the codec never supplies it
// with the ephemeral access token. Never wire an untrusted callback.
func (c *BoundGrantCodec) RefreshAndCommit(ctx context.Context, previous BoundGrant, scopes []string, commit func(context.Context, BoundGrant) error) (Secret, error) {
	s := previous.state
	if s == nil || !c.ready(ctx, s.meta.Key, s.meta.Resource, s.meta.Generation) || s.owner != c.codecState ||
		s.scopes.binding != c.ops.cfg.binding || s.fingerprint != c.fingerprint || s.meta.Generation == math.MaxUint64 || commit == nil {
		return Secret{}, NewFailure(InvalidGrant, NotDispatched)
	}
	req := RefreshRequest{RefreshToken: s.refresh, OriginalGrant: s.scopes, Resource: s.meta.Resource, Scopes: scopes}
	response, e := c.ops.Refresh(ctx, req)
	if e != nil {
		return Secret{}, e
	}
	rc, e := c.ops.cfg.RefreshResponseContext(req)
	if e != nil {
		return Secret{}, NewFailure(InvalidProviderResponse, AmbiguousOutcome)
	}
	validated, e := c.ops.cfg.ValidateResponse(rc, response)
	if e != nil {
		return Secret{}, e
	}
	if response.ExpiresAt.IsZero() || !c.ops.now().Before(response.ExpiresAt) || ctx.Err() != nil {
		return Secret{}, NewFailure(InvalidProviderResponse, AmbiguousOutcome)
	}
	rt := response.RefreshToken
	if rt.Empty() {
		rt = s.refresh
	} // Only a complete, validated response can omit replacement.
	next := c.bind(s.meta.Key, validated, rt, response.ExpiresAt, s.meta.Generation+1)
	if e = commit(ctx, next); e != nil {
		return Secret{}, e
	}
	if ctx.Err() != nil || !c.ops.now().Before(response.ExpiresAt) {
		return Secret{}, NewFailure(ReauthenticationRequired, UnknownOutcome)
	}
	return response.AccessToken, nil
}
