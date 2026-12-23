// Package oauthclient provides opt-in outbound OAuth client contracts and
// security foundations. It does not implement grant exchanges or sessions.
package oauthclient

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"
)

// Secret redacts default representations, including when embedded in another
// struct. The closure keeps raw bytes out of recursive fmt formatting even
// through private fields. This is not a vault or a memory-erasure guarantee.
type Secret struct{ reveal func() string }

func NewSecret(s string) Secret {
	if s == "" {
		return Secret{}
	}
	return Secret{reveal: func() string { return s }}
}
func (s Secret) Empty() bool { return s.reveal == nil }

// Reveal is an explicit handoff to trusted code. Never log its return value.
func (s Secret) Reveal() string {
	if s.Empty() {
		return ""
	}
	return s.reveal()
}
func (Secret) String() string               { return "[redacted]" }
func (Secret) GoString() string             { return "[redacted]" }
func (Secret) LogValue() slog.Value         { return slog.StringValue("[redacted]") }
func (Secret) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
func (Secret) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[redacted]")) }

var _ json.Marshaler = Secret{}

// CredentialRef is an opaque logical identifier, not the credential itself.
// It carries no file path, URI, or implicit loader.
type CredentialRef struct{ id Secret }

func NewCredentialRef(id string) (CredentialRef, error) {
	if len(id) == 0 || len(id) > 128 {
		return CredentialRef{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return CredentialRef{}, NewFailure(InvalidConfiguration, NotDispatched)
		}
	}
	if id == "." || id == ".." {
		return CredentialRef{}, NewFailure(InvalidConfiguration, NotDispatched)
	}
	return CredentialRef{id: NewSecret(id)}, nil
}

// ReferenceID is for the caller's trusted credential resolver only.
func (r CredentialRef) ReferenceID() string { return r.id.Reveal() }
func (r CredentialRef) Empty() bool         { return r.id.Empty() }
func (CredentialRef) String() string        { return "[redacted credential reference]" }
func (CredentialRef) GoString() string      { return "[redacted credential reference]" }
func (CredentialRef) LogValue() slog.Value {
	return slog.StringValue("[redacted credential reference]")
}
func (CredentialRef) MarshalJSON() ([]byte, error) { return []byte("null"), nil }
func (CredentialRef) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[redacted credential reference]"))
}

type AcquisitionRequest struct {
	Grant Grant
	// Code and PKCEVerifier apply only to AuthorizationCode.
	Code, PKCEVerifier Secret
	RedirectURI        string
	Authorization      AuthorizationContext
	Scopes             []string
	// Resource is an optional RFC 8707 resource indicator, not a network destination.
	Resource string
}
type RefreshRequest struct {
	RefreshToken  Secret
	OriginalGrant GrantedScopes
	Scopes        []string
	Resource      string
}
type RevocationRequest struct {
	Token Secret
	Hint  TokenHint
}
type TokenHint string

const (
	HintUnspecified TokenHint = ""
	HintAccess      TokenHint = "access_token"
	HintRefresh     TokenHint = "refresh_token"
)

type TokenType uint8

const Bearer TokenType = 1

// TokenResponse is a normalized contract, not a wire decoder. Zero ExpiresAt
// means the provider supplied no known expiry; consumers must not treat it as
// unlimited validity. Generation is assigned by the caller's future lifecycle
// owner, not trusted from provider data.
type TokenResponse struct {
	AccessToken, RefreshToken, IDToken Secret
	Type                               TokenType
	ExpiresAt                          time.Time
	Scopes                             ScopeField
	ProviderID, ClientID               string
	Generation                         uint64
}

// Each operation port is bound to one validated client configuration.
type Acquirer interface {
	Acquire(context.Context, AcquisitionRequest) (TokenResponse, error)
}
type Refresher interface {
	Refresh(context.Context, RefreshRequest) (TokenResponse, error)
}
type Revoker interface {
	Revoke(context.Context, RevocationRequest) error
}
