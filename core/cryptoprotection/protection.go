// Package cryptoprotection defines authenticated data protection independently
// of any key manager, application domain, or persistence mechanism.
package cryptoprotection

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
)

const (
	MaxPlaintext    = 64 << 10
	MaxCiphertext   = 128 << 10
	MaxBindingField = 128
	MaxKeyReference = 63
	FormatVersion   = 1
)

var (
	ErrConfiguration = errors.New("invalid protection configuration")
	ErrInput         = errors.New("invalid protection input")
	ErrFormat        = errors.New("invalid protected format")
	ErrLimit         = errors.New("protection size limit exceeded")
	ErrKey           = errors.New("unknown protection key reference")
	ErrRejected      = errors.New("protected data rejected")
	ErrDenied        = errors.New("protection provider denied access")
	ErrUnavailable   = errors.New("protection provider unavailable")
	ErrResponse      = errors.New("invalid protection provider response")
)

// Binding is selected by the authorized caller, never derived from untrusted
// envelope metadata. Scope may be empty. All other components are mandatory.
// The fields are authenticated, not encrypted or evidence of authorization.
type Binding struct {
	Purpose, Application, Object, Scope, Contract string
}

// Provider authenticates the entire associatedData using an authenticated
// cipher; it must not interpret it as unauthenticated metadata. Seal uses the
// active version, Open authenticates a particular version, and Rewrap
// authenticates the input before using the active version without exposing
// plaintext to the caller. Overlapping calls must be safe. Providers do not
// retain input buffers and transfer ownership of output slices to the Engine.
type Provider interface {
	Seal(ctx context.Context, key string, plaintext, associatedData []byte) (uint32, []byte, error)
	Open(ctx context.Context, key string, version uint32, ciphertext, associatedData []byte) ([]byte, error)
	Rewrap(ctx context.Context, key string, version uint32, ciphertext, associatedData []byte) (uint32, []byte, error)
}

// ProviderFault lets optional adapters classify a failure without importing
// this package. Unknown codes or errors are unavailable; raw diagnostics never
// cross the Engine boundary. Valid codes: key, rejected, denied, response,
// limit, unavailable. Context cancellation and deadlines are preserved.
type ProviderFault interface {
	error
	CryptoFailure() string
}

// Engine composes the provider explicitly and does not own its lifecycle.
type Engine struct{ provider Provider }

func New(p Provider) (*Engine, error) {
	if p == nil {
		return nil, ErrConfiguration
	}
	v := reflect.ValueOf(p)
	switch v.Kind() {
	case reflect.Pointer, reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Slice:
		if v.IsNil() {
			return nil, ErrConfiguration
		}
	}
	return &Engine{provider: p}, nil
}

func validKey(s string) bool {
	if len(s) == 0 || len(s) > MaxKeyReference {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_')) {
			return false
		}
	}
	return true
}
func bindingData(key string, b Binding) ([]byte, error) {
	if !validKey(key) {
		return nil, ErrKey
	}
	out := []byte("YBF-PROTECTION\x00\x01")
	for n, s := range []string{key, b.Purpose, b.Application, b.Object, b.Scope, b.Contract} {
		if len(s) > MaxBindingField || len(s) == 0 && n != 4 {
			return nil, ErrInput
		}
		for i := range len(s) {
			if s[i] < '!' || s[i] > '~' {
				return nil, ErrInput
			}
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(s)))
		out = append(out, s...)
	}
	return out, nil
}

func safeError(ctx context.Context, err error) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	var f ProviderFault
	if errors.As(err, &f) {
		switch f.CryptoFailure() {
		case "key":
			return ErrKey
		case "rejected":
			return ErrRejected
		case "denied":
			return ErrDenied
		case "response":
			return ErrResponse
		case "limit":
			return ErrLimit
		}
	}
	return ErrUnavailable
}

func (e *Engine) Seal(ctx context.Context, key string, b Binding, plaintext []byte) (Envelope, error) {
	if e == nil || e.provider == nil {
		return Envelope{}, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return Envelope{}, err
	}
	if len(plaintext) == 0 {
		return Envelope{}, ErrInput
	}
	if len(plaintext) > MaxPlaintext {
		return Envelope{}, ErrLimit
	}
	aad, err := bindingData(key, b)
	if err != nil {
		return Envelope{}, err
	}
	v, ciphertext, err := e.provider.Seal(ctx, key, plaintext, aad)
	if err = safeError(ctx, err); err != nil {
		return Envelope{}, err
	}
	return fromProvider(key, v, ciphertext)
}
func (e *Engine) Open(ctx context.Context, key string, b Binding, p Envelope) ([]byte, error) {
	if e == nil || e.provider == nil {
		return nil, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := p.valid(); err != nil {
		return nil, err
	}
	if key != p.key {
		return nil, ErrKey
	}
	aad, err := bindingData(key, b)
	if err != nil {
		return nil, err
	}
	plaintext, err := e.provider.Open(ctx, key, p.version, bytes.Clone(p.ciphertext), aad)
	if err = safeError(ctx, err); err != nil {
		return nil, err
	}
	if len(plaintext) == 0 || len(plaintext) > MaxPlaintext {
		return nil, ErrResponse
	}
	return plaintext, nil
}
func (e *Engine) Rewrap(ctx context.Context, key string, b Binding, p Envelope) (Envelope, error) {
	if e == nil || e.provider == nil {
		return Envelope{}, ErrConfiguration
	}
	if err := ctx.Err(); err != nil {
		return Envelope{}, err
	}
	if err := p.valid(); err != nil {
		return Envelope{}, err
	}
	if key != p.key {
		return Envelope{}, ErrKey
	}
	aad, err := bindingData(key, b)
	if err != nil {
		return Envelope{}, err
	}
	v, ciphertext, err := e.provider.Rewrap(ctx, key, p.version, bytes.Clone(p.ciphertext), aad)
	if err = safeError(ctx, err); err != nil {
		return Envelope{}, err
	}
	if v < p.version {
		return Envelope{}, ErrResponse
	}
	return fromProvider(key, v, ciphertext)
}
