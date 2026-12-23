// Package security implements an opt-in boundary for independently supplied
// authentication and authorization ports. It does not decide policy.
package security

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SubjectKey is a comparable external identity key. Authority must namespace
// Subject within its real uniqueness boundary (for example, issuer and realm).
// Values are case-sensitive and are never normalized by this package.
type SubjectKey struct {
	Authority string
	Subject   string
}

// PrincipalKind describes the authenticated subject, not the calling service.
type PrincipalKind uint8

const (
	Unspecified PrincipalKind = iota
	Human
	Workload
)

// Identity contains only verified identifiers. Its zero value is invalid.
// Constructing a value does not authenticate it; only a trusted Authenticator
// may establish the identity in a Boundary.
type Identity struct {
	subject SubjectKey
	tenant  string
	kind    PrincipalKind
}

// NewIdentity constructs an identity from verified provider data. External
// tenant is optional and never substitutes for an application's local tenant.
func NewIdentity(subject SubjectKey, externalTenant string, kind PrincipalKind) (Identity, error) {
	id := Identity{subject: subject, tenant: externalTenant, kind: kind}
	if !id.valid() {
		return Identity{}, ErrInvalidIdentity
	}
	return id, nil
}

func (i Identity) Subject() SubjectKey    { return i.subject }
func (i Identity) ExternalTenant() string { return i.tenant }
func (i Identity) Kind() PrincipalKind    { return i.kind }

func (i Identity) valid() bool {
	return identifier(i.subject.Authority) && identifier(i.subject.Subject) &&
		(i.tenant == "" || identifier(i.tenant)) && (i.kind == Unspecified || i.kind == Human || i.kind == Workload)
}

func identifier(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

type identityKey struct{}

// IdentityFromContext returns the authenticated identity of a live request.
// A transport must establish a new identity for each request; this package
// does not validate wire credentials or establish application tenant scope.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	if ctx == nil || ctx.Err() != nil {
		return Identity{}, false
	}
	id, ok := ctx.Value(identityKey{}).(Identity)
	return id, ok && id.valid()
}
