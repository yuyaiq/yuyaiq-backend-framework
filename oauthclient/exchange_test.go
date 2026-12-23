package oauthclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

const subjectFixture = "synthetic-subject-canary"
const actorFixture = "synthetic-actor-canary"
const validExchange = `{"access_token":"fixture-output","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","scope":"read","expires_in":30}`

func TestRFC8693Historical(t *testing.T) {
	for _, tc := range []struct {
		id, body    string
		code, calls int
		alter       func(*ExchangePolicy, *ExchangeRequest)
		kind        ErrorKind
		outcome     Outcome
	}{
		{"EX-001", validExchange, 200, 1, nil, 0, 0},
		{"EX-002", `{"error":"invalid_grant"}`, 400, 1, func(_ *ExchangePolicy, r *ExchangeRequest) { r.Subject.Value = NewSecret("unrecognized-subject") }, InvalidGrant, ProviderRejected},
		{"EX-003", "", 0, 0, func(_ *ExchangePolicy, r *ExchangeRequest) { r.Subject.Type = "urn:fixture:unsupported" }, UnsupportedCapability, NotDispatched},
		{"EX-004", validExchange, 200, 1, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.ActorType = ExchangeAccessToken
			r.Actor = ExchangeToken{NewSecret(actorFixture), ExchangeAccessToken}
		}, 0, 0},
		{"EX-005", "", 0, 0, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.ActorType = ExchangeAccessToken
			r.Actor = ExchangeToken{Value: NewSecret(actorFixture)}
		}, InvalidGrant, NotDispatched},
		{"EX-005-unauthorized", `{"error":"invalid_grant"}`, 400, 1, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.ActorType = ExchangeAccessToken
			r.Actor = ExchangeToken{NewSecret("unrecognized-actor"), ExchangeAccessToken}
		}, InvalidGrant, ProviderRejected},
		{"EX-005-not-selected", "", 0, 0, func(_ *ExchangePolicy, r *ExchangeRequest) {
			r.Actor = ExchangeToken{NewSecret(actorFixture), ExchangeAccessToken}
		}, InvalidGrant, NotDispatched},
		{"EX-006", validExchange, 200, 1, nil, 0, 0},
		{"EX-007", "", 0, 0, func(_ *ExchangePolicy, r *ExchangeRequest) { r.Audience = "other-api" }, TrustPolicyViolation, NotDispatched},
		{"EX-008", validExchange, 200, 1, func(p *ExchangePolicy, r *ExchangeRequest) { p.Resource = targetA; r.Resource = targetA }, 0, 0},
		{"EX-009", "", 0, 0, func(_ *ExchangePolicy, r *ExchangeRequest) { r.Scopes = []string{"read", "write"} }, TrustPolicyViolation, NotDispatched},
		{"EX-010", `{"access_token":"fixture-artifact","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A"}`, 200, 1, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.RequestedType = ExchangeJWT
			r.RequestedType = ExchangeJWT
		}, 0, 0},
		{"EX-010-not-bearer", strings.Replace(validExchange, "Bearer", "other", 1), 200, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"EX-011", `{"access_token":"fixture-output","token_type":"Bearer"}`, 200, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"EX-011-incompatible", strings.Replace(validExchange, string(ExchangeAccessToken), string(ExchangeJWT), 1), 200, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"EX-012", validExchange, 200, 1, nil, 0, 0},
		{"EX-013-unexpected-RT", strings.Replace(validExchange, `"expires_in":30`, `"expires_in":30,"refresh_token":"fixture-rt"`, 1), 200, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"EX-014", `{"error":"invalid_target"}`, 400, 1, nil, InvalidTarget, ProviderRejected},
		{"EX-016", strings.Replace(validExchange, `"read"`, `"read write"`, 1), 200, 1, nil, TrustPolicyViolation, AmbiguousOutcome},
		{"EX-016-separate-ceilings", `{"error":"invalid_scope"}`, 400, 1, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.ActorType = ExchangeAccessToken
			p.Scopes = []string{"read", "write"}
			r.Actor = ExchangeToken{NewSecret(actorFixture), ExchangeAccessToken}
			r.Scopes = []string{"write"}
		}, InvalidGrant, ProviderRejected},
		{"EX-017", `{"error":"invalid_grant","error_description":"synthetic-subject-canary"}`, 400, 1, nil, InvalidGrant, ProviderRejected},
		{"EX-018", `{"error":"invalid_grant","error_description":"synthetic-actor-canary"}`, 400, 1, func(p *ExchangePolicy, r *ExchangeRequest) {
			p.ActorType = ExchangeAccessToken
			r.Actor = ExchangeToken{NewSecret(actorFixture), ExchangeAccessToken}
		}, InvalidGrant, ProviderRejected},
		{"duplicated-type", strings.Replace(validExchange, `"expires_in":30`, `"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"`, 1), 200, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"mixed-error-success", `{"error":"invalid_target","issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}`, 400, 1, nil, InvalidProviderResponse, AmbiguousOutcome},
		{"uncertain-no-replay", "", 503, 1, nil, ProviderUnavailable, AmbiguousOutcome},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p := ExchangePolicy{Audience: "lab-api", Scopes: []string{"read"}, SubjectType: ExchangeAccessToken, RequestedType: ExchangeAccessToken}
			r := ExchangeRequest{Subject: ExchangeToken{NewSecret(subjectFixture), ExchangeAccessToken}, Audience: p.Audience, Scopes: []string{"read"}, RequestedType: ExchangeAccessToken}
			if tc.alter != nil {
				tc.alter(&p, &r)
			}
			f := setupOperation(t, fixtureSpec{}, func(w http.ResponseWriter, req *http.Request) {
				form := req.PostForm
				if req.URL.Path != "/token" || form.Get("grant_type") != exchangeGrant ||
					form.Get("subject_token") != r.Subject.Value.Reveal() || form.Get("subject_token_type") != string(r.Subject.Type) ||
					form.Get("actor_token") != r.Actor.Value.Reveal() || form.Get("actor_token_type") != string(r.Actor.Type) ||
					form.Get("audience") != r.Audience || form.Get("resource") != r.Resource ||
					form.Get("scope") != strings.Join(r.Scopes, " ") || form.Get("requested_token_type") != string(r.RequestedType) ||
					form.Has("refresh_token") || form.Has("code") {
					t.Error("unexpected exchange form")
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			})
			x, err := NewExchangeClient(f.o, &p)
			if err != nil {
				t.Fatal(err)
			}
			p.Scopes[0] = "caller-mutation"
			got, err := x.Exchange(t.Context(), r)
			if tc.kind == 0 {
				want := ExchangeBearer
				if r.RequestedType == ExchangeJWT {
					want = ExchangeOpaqueArtifact
				}
				if err != nil || got.Token.Empty() || got.Usage != want || got.IssuedType != r.RequestedType || got.Audience != r.Audience || got.Resource != r.Resource {
					t.Fatalf("no bounded result: %v", err)
				}
			} else {
				var failure Failure
				if !errors.As(err, &failure) || failure.Kind() != tc.kind || failure.Outcome() != tc.outcome || !got.Token.Empty() {
					t.Fatalf("unexpected failure: %v (%v)", err, failure.Outcome())
				}
			}
			if f.seen.Load() != int32(tc.calls) || f.resolved.Load() != int32(tc.calls) {
				t.Fatal("unexpected dispatch or credential lookup count")
			}
			if tc.id == "EX-017" || tc.id == "EX-018" {
				js, e := json.Marshal(r)
				if e != nil {
					t.Fatal("JSON encoding failed")
				}
				var logs strings.Builder
				slog.New(slog.NewJSONHandler(&logs, nil)).Info("fixture", "subject", r.Subject.Value, "actor", r.Actor.Value, "failure", err)
				formatted := fmt.Sprintf("%v %+v %#v %v %#v %s %s", r, r, r, err, err, js, logs.String())
				if strings.Contains(formatted, subjectFixture) || strings.Contains(formatted, actorFixture) {
					t.Fatal("sensitive value exposed")
				}
			}
		})
	}
	t.Run("EX-015", func(t *testing.T) {
		f := setupOperation(t, fixtureSpec{}, func(http.ResponseWriter, *http.Request) { t.Error("unsupported profile dispatched") })
		x, err := NewExchangeClient(f.o, nil)
		var failure Failure
		if x != nil || !errors.As(err, &failure) || failure.Kind() != UnsupportedCapability ||
			failure.Outcome() != NotDispatched || f.seen.Load() != 0 || f.resolved.Load() != 0 {
			t.Fatal("missing capability was not fail-closed")
		}
	})
}
