// Package custody composes opt-in authenticated grant custody and recovery.
// Callers retain responsibility for grant authorization and provider validity.
package custody

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/cryptoprotection"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
)

// Protector implements the existing KeyProtector port. Deployment selects
// the engine, application domain and fixed key reference, never a request.
type Protector struct {
	engine           *cryptoprotection.Engine
	application, key string
}

var _ oauth.KeyProtector = (*Protector)(nil)

func NewProtector(e *cryptoprotection.Engine, application, key string) (*Protector, error) {
	if e == nil || application == "" || len(application) > cryptoprotection.MaxBindingField || key == "" || len(key) > cryptoprotection.MaxKeyReference {
		return nil, oauth.ErrGrantContext
	}
	for _, c := range application {
		if c < '!' || c > '~' {
			return nil, oauth.ErrGrantContext
		}
	}
	for i, c := range key {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c == '_' || c == '-')) {
			return nil, oauth.ErrGrantContext
		}
	}
	return &Protector{e, application, key}, nil
}
func (p *Protector) binding(aad []byte) cryptoprotection.Binding {
	d := sha256.Sum256(aad)
	return cryptoprotection.Binding{Purpose: "oauth-grant-custody", Application: p.application, Object: hex.EncodeToString(d[:]), Contract: "oauth-context-sha256-v1"}
}
func (p *Protector) Protect(ctx context.Context, aad, plain []byte) ([]byte, error) {
	if p == nil || ctx == nil || len(aad) == 0 || len(plain) == 0 || len(plain) > cryptoprotection.MaxPlaintext {
		return nil, oauth.ErrCustodyUnavailable
	}
	e, err := p.engine.Seal(ctx, p.key, p.binding(aad), plain)
	if err != nil {
		return nil, oauth.ErrCustodyUnavailable
	}
	raw, err := e.MarshalBinary()
	if err != nil {
		return nil, oauth.ErrCustodyUnavailable
	}
	return raw, nil
}
func (p *Protector) Open(ctx context.Context, aad, raw []byte) ([]byte, error) {
	if p == nil || ctx == nil || len(aad) == 0 {
		return nil, oauth.ErrGrantProvenance
	}
	e, err := cryptoprotection.ParseEnvelope(raw)
	if err != nil {
		return nil, oauth.ErrGrantProvenance
	}
	out, err := p.engine.Open(ctx, p.key, p.binding(aad), e)
	if err != nil {
		if errors.Is(err, cryptoprotection.ErrRejected) || errors.Is(err, cryptoprotection.ErrKey) {
			return nil, oauth.ErrGrantProvenance
		}
		return nil, oauth.ErrCustodyUnavailable
	}
	return out, nil
}

// Rewrap migrates protected bytes without projecting plaintext to the caller.
func (p *Protector) Rewrap(ctx context.Context, aad, raw []byte) ([]byte, error) {
	if p == nil || ctx == nil || len(aad) == 0 {
		return nil, oauth.ErrCustodyUnavailable
	}
	in, err := cryptoprotection.ParseEnvelope(raw)
	if err != nil {
		return nil, oauth.ErrGrantProvenance
	}
	out, err := p.engine.Rewrap(ctx, p.key, p.binding(aad), in)
	if err != nil {
		return nil, oauth.ErrCustodyUnavailable
	}
	return out.MarshalBinary()
}
