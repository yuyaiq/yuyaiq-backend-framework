package oidcsecurity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

type bearerKey struct{}
type bearerEvidence struct{ value string }

const maxSupportedTokenBytes = 16 * 1024

// WithBearerEvidence attaches a single credential to a private input context.
// Pair with securityhttp.Bearer; never attach to a business context.
func WithBearerEvidence(ctx context.Context, token string) (context.Context, error) {
	if err := contextError(ctx); err != nil {
		return nil, err
	}
	if token == "" || len(token) > maxSupportedTokenBytes || strings.ContainsAny(token, " \t\r\n") {
		return nil, security.ErrUnauthenticated
	}
	return context.WithValue(ctx, bearerKey{}, bearerEvidence{token}), nil
}

func (a *Adapter) Authenticate(ctx context.Context) (security.Identity, error) {
	if err := contextError(ctx); err != nil {
		return security.Identity{}, err
	}
	if a == nil || a.lifetime == nil {
		return security.Identity{}, security.ErrInvalidConfiguration
	}
	evidence, ok := ctx.Value(bearerKey{}).(bearerEvidence)
	token := evidence.value
	if !ok || len(token) > a.cfg.MaxTokenBytes {
		return security.Identity{}, security.ErrUnauthenticated
	}
	var result security.Identity
	err := a.verifyCompact(ctx, token,
		func(h map[string]json.RawMessage) bool {
			typ, ok := field(h, "typ", 32)
			return len(h) == 3 && ok && a.validType(typ)
		},
		func(claims map[string]json.RawMessage, _ string, now time.Time) bool {
			var ok bool
			result, ok = a.identity(claims, now)
			return ok
		})
	if err != nil {
		return security.Identity{}, err
	}
	return result, nil
}

// verifyCompact authenticates against the pinned key snapshot. The caller
// supplies a token-class-specific header and claim policy.
func (a *Adapter) verifyCompact(ctx context.Context, token string, header func(map[string]json.RawMessage) bool, accept func(map[string]json.RawMessage, string, time.Time) bool) error {
	parts := strings.SplitN(token, ".", 4)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return security.ErrUnauthenticated
	}
	// Parse bounded compact input strictly before any I/O; unverified claims
	// can only reject requests, never select a provider or produce an identity.
	hd, err := decodeCompact(parts[0])
	if err != nil {
		return security.ErrUnauthenticated
	}
	h, err := object(hd)
	if err != nil || !header(h) {
		return security.ErrUnauthenticated
	}
	alg, aok := field(h, "alg", 16)
	kid, kok := field(h, "kid", 128)
	if !aok || !kok || !a.allows(alg) {
		return security.ErrUnauthenticated
	}
	payload, err := decodeCompact(parts[1])
	if err != nil {
		return security.ErrUnauthenticated
	}
	if _, err = decodeCompact(parts[2]); err != nil {
		return security.ErrUnauthenticated
	}
	claims, err := object(payload)
	if err != nil {
		return security.ErrUnauthenticated
	}
	if !accept(claims, alg, time.Now()) {
		return security.ErrUnauthenticated
	}
	jws, err := jose.ParseSignedCompact(token, a.algorithms)
	if err != nil {
		return security.ErrUnauthenticated
	}
	set, key, err := a.key(ctx, kid, alg)
	if err != nil {
		return err
	}
	signed, err := jws.Verify(key.public)
	if err != nil || !bytes.Equal(payload, signed) {
		return security.ErrUnauthenticated
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := contextError(ctx); err != nil {
		return err
	}
	if a.closed || a.snapshot != set || !time.Now().Before(set.until) {
		return security.ErrUnavailable
	}
	if !accept(claims, alg, time.Now()) {
		return security.ErrUnauthenticated
	}
	return nil
}

// No whitespace or alternate encodings in compact JWS segments.
func decodeCompact(s string) ([]byte, error) {
	for _, c := range []byte(s) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return nil, invalidJSON
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func (a *Adapter) allows(s string) bool {
	for _, v := range a.algorithms {
		if string(v) == s {
			return true
		}
	}
	return false
}
func (a *Adapter) validType(s string) bool {
	if a.cfg.Profile == RFC9068 {
		return strings.EqualFold(s, "at+jwt") || strings.EqualFold(s, "application/at+jwt")
	}
	return strings.EqualFold(s, "JWT")
}
func identifier(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && utf8.ValidString(s) &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == utf8.RuneError })
}
func numericDate(raw json.RawMessage) (time.Time, bool) {
	// Integer seconds only, no float, strings, exponent, null or overflows.
	if len(raw) == 0 || len(raw) > 12 {
		return time.Time{}, false
	}
	for _, b := range raw {
		if b < '0' || b > '9' {
			return time.Time{}, false
		}
	}
	s, e := strconv.ParseInt(string(raw), 10, 64)
	if e != nil || s <= 0 || s > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(s, 0), true
}

func audience(raw json.RawMessage, want string) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == want
	}
	var values []string
	if json.Unmarshal(raw, &values) != nil || len(values) == 0 || len(values) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if !identifier(v, 512) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return seen[want]
}

func (a *Adapter) identity(o map[string]json.RawMessage, now time.Time) (security.Identity, bool) {
	iss, ok := field(o, "iss", 2048)
	sub, sok := field(o, "sub", 512)
	if !ok || iss != a.cfg.Issuer || !sok || !audience(o["aud"], a.cfg.Audience) {
		return security.Identity{}, false
	}
	exp, eok := numericDate(o["exp"])
	iat, iok := numericDate(o["iat"])
	future := now.Add(a.cfg.ClockSkew)
	if !eok || !iok || !now.Before(exp.Add(a.cfg.ClockSkew)) || iat.After(future) ||
		!iat.Before(exp) || exp.Sub(iat) > a.cfg.MaxTokenLifetime {
		return security.Identity{}, false
	}
	if raw, exists := o["nbf"]; exists {
		nbf, ok := numericDate(raw)
		if !ok || nbf.After(future) || !nbf.Before(exp) {
			return security.Identity{}, false
		}
	}
	// This adapter does not enforce proof of possession. Never downgrade a
	// sender-constrained token to an ordinary Bearer credential.
	if _, exists := o["cnf"]; exists {
		return security.Identity{}, false
	}
	if a.cfg.Profile == RFC9068 {
		if _, ok := field(o, "jti", 512); !ok {
			return security.Identity{}, false
		}
		if _, ok := field(o, "client_id", 512); !ok {
			return security.Identity{}, false
		}
		if _, present := o["typ"]; present {
			v, ok := field(o, "typ", 32)
			if !ok || v != "Bearer" {
				return security.Identity{}, false
			}
		}
	} else {
		v, ok := field(o, "typ", 32)
		if !ok || v != "Bearer" {
			return security.Identity{}, false
		}
	}
	var tenant string
	if _, present := o[a.cfg.TenantClaim]; a.cfg.TenantClaim != "" && present {
		tenant, ok = field(o, a.cfg.TenantClaim, 512)
		if !ok {
			return security.Identity{}, false
		}
	}
	kind := security.Unspecified
	if _, present := o[a.cfg.KindClaim]; a.cfg.KindClaim != "" && present {
		switch v, ok := field(o, a.cfg.KindClaim, 16); {
		case ok && v == "human":
			kind = security.Human
		case ok && v == "workload":
			kind = security.Workload
		default:
			return security.Identity{}, false
		}
	}
	id, e := security.NewIdentity(security.SubjectKey{Authority: a.cfg.Issuer, Subject: sub}, tenant, kind)
	return id, e == nil
}
