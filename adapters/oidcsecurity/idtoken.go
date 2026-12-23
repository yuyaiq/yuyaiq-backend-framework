package oidcsecurity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

// IDTokenVerifier pins a single OP and RP client. It is deliberately not an
// Authenticator or an access-token adapter. Only a single trusted audience
// is accepted by this profile. All existing key-fetch limits apply.
type IDTokenVerifier struct {
	keys                 *Adapter
	keycloakPayloadTypes bool
}

func NewIDTokenVerifier(config Config) (*IDTokenVerifier, error) {
	return newIDTokenVerifier(config, false)
}

// NewKeycloakIDTokenVerifier explicitly selects the Keycloak RP profile for
// the exact issuer and audience in config. It requires the provider's signed
// payload types, separately from JOSE typ. The bearer adapter is unchanged.
func NewKeycloakIDTokenVerifier(config Config) (*IDTokenVerifier, error) {
	return newIDTokenVerifier(config, true)
}

func newIDTokenVerifier(config Config, keycloakPayloadTypes bool) (*IDTokenVerifier, error) {
	// Profile is needed by the shared key source constructor but its bearer
	// policy is not used for this independent ID-token verifier.
	config.Profile = RFC9068
	a, err := New(config)
	if err != nil {
		return nil, err
	}
	return &IDTokenVerifier{keys: a, keycloakPayloadTypes: keycloakPayloadTypes}, nil
}

func (v *IDTokenVerifier) Issuer() string {
	if v == nil || v.keys == nil {
		return ""
	}
	return v.keys.cfg.Issuer
}
func (v *IDTokenVerifier) Audience() string {
	if v == nil || v.keys == nil {
		return ""
	}
	return v.keys.cfg.Audience
}

func (v *IDTokenVerifier) Close() {
	if v != nil && v.keys != nil {
		v.keys.Close()
	}
}

func (v *IDTokenVerifier) Verify(ctx context.Context, raw, nonce, accessToken string) (string, error) {
	return v.verify(ctx, raw, nonce, accessToken, nil)
}

func (v *IDTokenVerifier) VerifyFederatedLogin(ctx context.Context, raw, nonce, accessToken string) (string, string, error) {
	var sid string
	sub, err := v.verify(ctx, raw, nonce, accessToken, &sid)
	if err != nil {
		return "", "", err
	}
	return sub, sid, nil
}

func (v *IDTokenVerifier) verify(ctx context.Context, raw, nonce, accessToken string, sid *string) (string, error) {
	if err := contextError(ctx); err != nil {
		return "", err
	}
	if v == nil || v.keys == nil || nonce == "" || len(nonce) > 256 || len(raw) > v.keys.cfg.MaxTokenBytes {
		return "", security.ErrUnauthenticated
	}
	a := v.keys
	var subject string
	err := a.verifyCompact(ctx, raw, func(h map[string]json.RawMessage) bool {
		for k := range h {
			if k != "alg" && k != "kid" && k != "typ" {
				return false
			}
		}
		if h["typ"] == nil {
			return true
		}
		typ, ok := field(h, "typ", 32)
		return ok && strings.EqualFold(typ, "JWT")
	}, func(c map[string]json.RawMessage, _ string, now time.Time) bool {
		cfg := a.cfg
		iss, iok := field(c, "iss", 2048)
		sub, sok := field(c, "sub", 512)
		n, nok := field(c, "nonce", 256)
		exp, eok := numericDate(c["exp"])
		iat, tok := numericDate(c["iat"])
		if !iok || iss != cfg.Issuer || !sok || !nok || subtle.ConstantTimeCompare([]byte(n), []byte(nonce)) != 1 ||
			!onlyAudience(c["aud"], cfg.Audience) || !eok || !tok || !now.Before(exp.Add(cfg.ClockSkew)) ||
			iat.After(now.Add(cfg.ClockSkew)) || !iat.Before(exp) || exp.Sub(iat) > cfg.MaxTokenLifetime {
			return false
		}
		if r := c["nbf"]; r != nil {
			nbf, ok := numericDate(r)
			if !ok || nbf.After(now.Add(cfg.ClockSkew)) || !nbf.Before(exp) {
				return false
			}
		}
		if _, present := c["azp"]; present {
			azp, ok := field(c, "azp", 512)
			if !ok || azp != cfg.Audience {
				return false
			}
		}
		if _, present := c["at_hash"]; present {
			// All algorithms supported by the pinned key source use SHA-256.
			hash, ok := field(c, "at_hash", 64)
			d := sha256.Sum256([]byte(accessToken))
			if !ok || accessToken == "" || subtle.ConstantTimeCompare([]byte(hash), []byte(base64.RawURLEncoding.EncodeToString(d[:16]))) != 1 {
				return false
			}
		}
		if !v.payloadType(c, "ID") {
			return false
		} // Never accept a provider access-token class assertion.
		if _, present := c["cnf"]; present {
			return false
		}
		if sid != nil {
			value, ok := field(c, "sid", 512)
			if !ok || c["events"] != nil {
				return false
			}
			*sid = value
		}
		subject = sub
		return true
	})
	if err != nil {
		return "", err
	}
	return subject, nil
}

func onlyAudience(raw json.RawMessage, want string) bool {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == want
	}
	var a []string
	return json.Unmarshal(raw, &a) == nil && len(a) == 1 && a[0] == want
}

// payloadType is called inside each specialized signature/claims verifier.
// Do not use a claim to select the verifier or the issuer.
func (v *IDTokenVerifier) payloadType(claims map[string]json.RawMessage, expected string) bool {
	if !v.keycloakPayloadTypes {
		_, present := claims["typ"]
		return !present
	}
	value, ok := field(claims, "typ", 16)
	return ok && value == expected
}
