package oidcsecurity

import (
	"context"
	"encoding/json"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// VerifyLogout has rules separate from Verify/VerifyFederatedLogin and uses only
// the pinned issuer's key source. This profile requires a sid and a bounded exp.
func (v *IDTokenVerifier) VerifyLogout(ctx context.Context, raw string) (sid, subject, eventID string, err error) {

	if err := contextError(ctx); err != nil {
		return "", "", "", err
	}
	if v == nil || v.keys == nil || len(raw) > v.keys.cfg.MaxTokenBytes {
		return "", "", "", security.ErrUnauthenticated
	}
	a := v.keys
	err = a.verifyCompact(ctx, raw, func(h map[string]json.RawMessage) bool {
		for k := range h {
			if k != "alg" && k != "kid" && k != "typ" {
				return false
			}
		}
		if h["typ"] == nil {
			return true
		}
		typ, ok := field(h, "typ", 32)
		return ok && (typ == "JWT" || typ == "logout+jwt")
	}, func(c map[string]json.RawMessage, _ string, now time.Time) bool {
		cfg := a.cfg
		iss, iok := field(c, "iss", 2048)
		session, sok := field(c, "sid", 512)
		jti, jok := field(c, "jti", 512)
		iat, aok := numericDate(c["iat"])
		exp, eok := numericDate(c["exp"])
		if !iok || iss != cfg.Issuer || !sok || !jok || !onlyAudience(c["aud"], cfg.Audience) ||
			!aok || !eok || !iat.Before(exp) || iat.After(now.Add(cfg.ClockSkew)) ||
			!now.Before(exp.Add(cfg.ClockSkew)) || exp.Sub(iat) > cfg.MaxTokenLifetime || exp.Sub(iat) > 5*time.Minute ||
			c["nonce"] != nil || c["cnf"] != nil || c["at_hash"] != nil || !v.payloadType(c, "Logout") {
			return false
		}
		if c["azp"] != nil {
			val, ok := field(c, "azp", 512)
			if !ok || val != cfg.Audience {
				return false
			}
		}
		if c["nbf"] != nil {
			n, ok := numericDate(c["nbf"])
			if !ok || n.After(now.Add(cfg.ClockSkew)) || !n.Before(exp) {
				return false
			}
		}
		var events map[string]json.RawMessage
		var payload map[string]json.RawMessage
		if json.Unmarshal(c["events"], &events) != nil || len(events) != 1 ||
			json.Unmarshal(events[logoutEvent], &payload) != nil || payload == nil || len(payload) != 0 {
			return false
		}
		sub := ""
		if c["sub"] != nil {
			var ok bool
			sub, ok = field(c, "sub", 512)
			if !ok {
				return false
			}
		}
		sid, subject, eventID = session, sub, jti
		return true
	})
	if err != nil {
		return "", "", "", err
	}
	return sid, subject, eventID, nil
}
