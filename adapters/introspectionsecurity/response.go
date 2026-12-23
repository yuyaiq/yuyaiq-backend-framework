package introspectionsecurity

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

func (a *Adapter) validate(body []byte) (security.Identity, error) {
	var zero security.Identity
	o, err := object(body)
	if err != nil {
		return zero, security.ErrUnavailable
	}
	switch string(o["active"]) {
	case "false":
		return zero, security.ErrUnauthenticated
	case "true":
	default:
		return zero, security.ErrUnavailable
	}
	iss, iok := field(o, "iss", 2048)
	sub, sok := field(o, "sub", 512)
	typ, tok := field(o, "typ", 32)
	if !iok || !sok || !tok {
		return zero, security.ErrUnavailable
	}
	audience, ok := audienceMatch(o["aud"], a.cfg.Audience)
	if !ok {
		return zero, security.ErrUnavailable
	}
	if iss != a.cfg.Issuer || !audience || typ != "Bearer" {
		return zero, security.ErrUnauthenticated
	}
	if raw, ok := o["token_type"]; ok {
		var tt string
		if json.Unmarshal(raw, &tt) != nil || !identifier(tt, 32) {
			return zero, security.ErrUnavailable
		}
		if !strings.EqualFold(tt, "Bearer") {
			return zero, security.ErrUnauthenticated
		}
	}
	if _, exists := o["cnf"]; exists {
		return zero, security.ErrUnauthenticated
	}
	now := time.Now()
	for _, key := range []string{"exp", "nbf", "iat"} {
		raw, ok := o[key]
		if !ok {
			continue
		}
		t, ok := numericDate(raw)
		if !ok {
			return zero, security.ErrUnavailable
		}
		if key == "exp" && !now.Before(t.Add(a.cfg.ClockSkew)) ||
			key != "exp" && t.After(now.Add(a.cfg.ClockSkew)) {
			return zero, security.ErrUnauthenticated
		}
	}
	tenant, ok := optionalIdentifier(o, a.cfg.TenantClaim, 512)
	if !ok {
		return zero, security.ErrUnavailable
	}
	principal, ok := optionalIdentifier(o, a.cfg.KindClaim, 32)
	if !ok {
		return zero, security.ErrUnavailable
	}
	kind := security.Unspecified
	switch principal {
	case "human":
		kind = security.Human
	case "workload":
		kind = security.Workload
	case "":
	default:
		return zero, security.ErrUnauthenticated
	}
	id, err := security.NewIdentity(security.SubjectKey{Authority: a.cfg.Issuer, Subject: sub}, tenant, kind)
	if err != nil {
		return zero, security.ErrUnavailable
	}
	return id, nil
}

func optionalIdentifier(o map[string]json.RawMessage, k string, limit int) (string, bool) {
	if k == "" {
		return "", true
	}
	if _, has := o[k]; !has {
		return "", true
	}
	return field(o, k, limit)
}
func numericDate(raw json.RawMessage) (time.Time, bool) {
	s := string(raw)
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return time.Time{}, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return time.Time{}, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}
func audienceMatch(raw json.RawMessage, want string) (bool, bool) {
	if len(raw) == 0 {
		return false, false
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil || !identifier(s, 512) {
			return false, false
		}
		return s == want, true
	}
	var items []string
	if json.Unmarshal(raw, &items) != nil || len(items) == 0 || len(items) > 64 {
		return false, false
	}
	seen := make(map[string]bool, len(items))
	matched := false
	for _, s := range items {
		if !identifier(s, 512) || seen[s] {
			return false, false
		}
		seen[s] = true
		matched = matched || s == want
	}
	return matched, true
}
