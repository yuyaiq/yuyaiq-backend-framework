package custody_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/cryptoprotection"
	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/custody"
)

type exchangeCipher struct {
	aead           cipher.AEAD
	seals, opens   atomic.Int32
	outage, tamper atomic.Bool
	protectedOnly  atomic.Bool
	canary         string
}

func (p *exchangeCipher) Seal(_ context.Context, _ string, b, aad []byte) (uint32, []byte, error) {
	p.seals.Add(1)
	if p.outage.Load() {
		return 0, nil, errors.New(p.canary)
	}
	ct := p.aead.Seal(nil, nil, b, aad)
	p.protectedOnly.Store(string(b) == p.canary &&
		!bytes.Contains(ct, []byte(p.canary)) && !bytes.Contains(aad, []byte(p.canary)))
	return 1, ct, nil
}
func (p *exchangeCipher) Open(_ context.Context, _ string, v uint32, b, aad []byte) ([]byte, error) {
	p.opens.Add(1)
	if p.outage.Load() || v != 1 {
		return nil, errors.New(p.canary)
	}
	if p.tamper.Load() {
		b = bytes.Clone(b)
		if len(b) > 0 {
			b[len(b)-1] ^= 1
		}
	}
	raw, err := p.aead.Open(nil, nil, b, aad)
	if err == nil && string(raw) != p.canary {
		clear(raw)
		return nil, errors.New("unexpected synthetic credential")
	}
	return raw, err
}
func (*exchangeCipher) Rewrap(context.Context, string, uint32, []byte, []byte) (uint32, []byte, error) {
	return 0, nil, errors.New("not available in fixture")
}

type actorKey struct{}
type caller struct {
	key                                    oauth.GrantKey
	allowAccept, allowVerify, allowDiscard bool
}

func TestEX013Contract(t *testing.T) {
	var wire atomic.Int32
	var reply atomic.Int32
	rt, sub, actor, secret := rand.Text(), rand.Text(), rand.Text(), rand.Text()
	f := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire.Add(1)
		w.Header().Set("Content-Type", "application/json")
		a, b, ok := r.BasicAuth()
		if err := r.ParseForm(); err != nil || !ok || a != "contract-client" || b != secret ||
			r.Method != "POST" || r.URL.Path != "/token" ||
			r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
			r.PostForm.Get("audience") != "app" || r.PostForm.Get("scope") != "read" ||
			r.PostForm.Get("requested_token_type") != string(oauth.ExchangeAccessToken) ||
			r.PostForm.Get("subject_token_type") != string(oauth.ExchangeAccessToken) ||
			r.PostForm.Get("actor_token_type") != string(oauth.ExchangeAccessToken) ||
			r.PostForm.Get("subject_token") != sub || r.PostForm.Get("actor_token") != actor {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		// This synthetic AS permits this registered pair and audience only.
		out := map[string]any{"access_token": "fixture-access", "token_type": "Bearer",
			"issued_token_type": oauth.ExchangeAccessToken, "expires_in": 60, "scope": "read"}
		switch reply.Load() {
		case 0:
			out["refresh_token"] = rt
		case 2:
			out["refresh_token"] = nil
		case 3:
			out["refresh_token"] = rt
			out["scope"] = "read elevated"
		case 4:
			_, _ = fmt.Fprintf(w, `{"access_token":"fixture-access","token_type":"Bearer","issued_token_type":%q,"scope":"read","refresh_token":%q,"refresh_token":%q}`, oauth.ExchangeAccessToken, rt, rt)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(f.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if e := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Certificate().Raw}), 0600); e != nil {
		t.Fatal("fixture CA unavailable")
	}
	profile, e := oauth.NewProfile(oauth.ProfileSpec{ID: "EX013", Issuer: f.URL, Protocol: oauth.OAuth2,
		TokenURL: f.URL + "/token", AllowedOrigins: []string{f.URL}, Grants: []oauth.Grant{oauth.ClientCredentials},
		ClientAuthentication: []oauth.AuthMethod{oauth.ClientSecretBasic}, Scopes: []string{"read"}})
	if e != nil {
		t.Fatal(e)
	}
	ref, e := oauth.NewCredentialRef("exchange-ref")
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := oauth.NewConfig(profile, oauth.ClientIdentity{ID: "contract-client"}, oauth.ClientAuth{Method: oauth.ClientSecretBasic, Credential: ref}, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	ops, e := oauth.NewOperations(cfg, func(_ context.Context, got oauth.CredentialRef) (oauth.Secret, error) {
		if got.ReferenceID() != ref.ReferenceID() {
			return oauth.Secret{}, errors.New("reference mismatch")
		}
		return oauth.NewSecret(secret), nil
	}, oauth.OperationOptions{RootCAFile: ca})
	if e != nil {
		t.Fatal(e)
	}
	x, e := oauth.NewExchangeClient(ops, &oauth.ExchangePolicy{Audience: "app", Scopes: []string{"read"},
		SubjectType: oauth.ExchangeAccessToken, ActorType: oauth.ExchangeAccessToken, RequestedType: oauth.ExchangeAccessToken})
	if e != nil {
		t.Fatal(e)
	}
	request := oauth.ExchangeRequest{Audience: "app", Scopes: []string{"read"}, RequestedType: oauth.ExchangeAccessToken,
		Subject: oauth.ExchangeToken{Type: oauth.ExchangeAccessToken, Value: oauth.NewSecret(sub)},
		Actor:   oauth.ExchangeToken{Type: oauth.ExchangeAccessToken, Value: oauth.NewSecret(actor)}}
	key := oauth.GrantKey{Tenant: "tenant-a", Namespace: "exchange", Principal: "owner", GrantID: "receipt-01"}
	allow := caller{key, true, true, true}
	ctx := context.WithValue(t.Context(), actorKey{}, allow)
	block, e := aes.NewCipher([]byte(rand.Text())[:16])
	if e != nil {
		t.Fatal(e)
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		t.Fatal(e)
	}
	crypto := &exchangeCipher{aead: aead, canary: rt}
	core, e := cryptoprotection.New(crypto)
	if e != nil {
		t.Fatal(e)
	}
	protector, e := custody.NewProtector(core, "exchange-fixture", "test-key")
	if e != nil {
		t.Fatal(e)
	}
	policy := oauth.ExchangeCustodyPolicy{ID: "contract-only", Retention: 10 * time.Second,
		Authorize: func(ctx context.Context, k oauth.GrantKey, a oauth.ExchangeCustodyAction) bool {
			who, ok := ctx.Value(actorKey{}).(caller)
			return ok && who.key == k && ((a == oauth.ExchangeCustodyAccept && who.allowAccept) ||
				(a == oauth.ExchangeCustodyVerify && who.allowVerify) || (a == oauth.ExchangeCustodyDiscard && who.allowDiscard))
		}}
	c, e := oauth.NewExchangeCustodian(x, protector, policy)
	if e != nil {
		t.Fatal(e)
	}

	checkFailure := func(t *testing.T, err error, kind oauth.ErrorKind, outcome oauth.Outcome) {
		t.Helper()
		var f oauth.Failure
		if !errors.As(err, &f) || f.Kind() != kind || f.Outcome() != outcome || strings.Contains(fmt.Sprint(err), rt) {
			t.Fatal("unexpected status or sensitive diagnostic")
		}
	}
	t.Run("EX-013-positive-authorized-only", func(t *testing.T) {
		before := wire.Load()
		result, ticket, e := c.ExchangeAndCustody(ctx, key, request)
		if e != nil || result.Token.Empty() || result.Usage != oauth.ExchangeBearer || result.IssuedType != oauth.ExchangeAccessToken ||
			!crypto.protectedOnly.Load() || crypto.seals.Load() != 1 || wire.Load() != before+1 {
			t.Fatal("authorized sealed exchange was not demonstrated")
		}
		if e = c.Verify(ctx, key, ticket); e != nil || crypto.opens.Load() != 1 || wire.Load() != before+1 {
			t.Fatal("receipt did not authenticate locally")
		}
		was := crypto.opens.Load()
		other := key
		other.Tenant = "tenant-b"
		otherCtx := context.WithValue(ctx, actorKey{}, caller{other, true, true, true})
		if c.Verify(otherCtx, other, ticket) == nil || c.Discard(otherCtx, other, ticket) == nil || crypto.opens.Load() != was {
			t.Fatal("cross-context use")
		}
		otherCustodian, e := oauth.NewExchangeCustodian(x, protector, policy)
		if e != nil || otherCustodian.Verify(ctx, key, ticket) == nil || crypto.opens.Load() != was {
			t.Fatal("foreign custodian opened receipt")
		}
		denied := context.WithValue(ctx, actorKey{}, caller{key, true, false, false})
		if c.Verify(denied, key, ticket) == nil || c.Discard(denied, key, ticket) == nil || crypto.opens.Load() != was {
			t.Fatal("caller authority bypass")
		}
		crypto.tamper.Store(true)
		if c.Verify(ctx, key, ticket) == nil {
			t.Fatal("tampered protected material accepted")
		}
		crypto.tamper.Store(false)
		crypto.outage.Store(true)
		if c.Verify(ctx, key, ticket) == nil {
			t.Fatal("protector outage allowed access")
		}
		crypto.outage.Store(false)
		raw, e := json.Marshal(ticket)
		var logs strings.Builder
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "receipt", ticket)
		if e != nil || string(raw) != "null" || strings.Contains(fmt.Sprintf("%#v %+v %v %s", ticket, result, ticket, logs.String()), rt) {
			t.Fatal("sensitive receipt representation")
		}
		copyTicket := ticket
		if c.Discard(ctx, key, ticket) != nil || c.Discard(ctx, key, copyTicket) != nil || c.Verify(ctx, key, copyTicket) == nil || wire.Load() != before+1 {
			t.Fatal("discard did not invalidate copies or dispatched OAuth I/O")
		}
	})
	t.Run("default-reject-and-unauthorized-before-dispatch", func(t *testing.T) {
		before := wire.Load()
		at, e := x.Exchange(ctx, request)
		checkFailure(t, e, oauth.InvalidProviderResponse, oauth.AmbiguousOutcome)
		if !at.Token.Empty() || wire.Load() != before+1 {
			t.Fatal("default path did not fail closed")
		}
		_, _, e = c.ExchangeAndCustody(t.Context(), key, request)
		checkFailure(t, e, oauth.TrustPolicyViolation, oauth.NotDispatched)
		if wire.Load() != before+1 {
			t.Fatal("unauthorized dispatch")
		}
	})
	for _, row := range []struct {
		name string
		mode int32
		kind oauth.ErrorKind
	}{
		{"missing-rt", 1, oauth.InvalidProviderResponse}, {"null-rt", 2, oauth.InvalidProviderResponse},
		{"scope-escalation", 3, oauth.TrustPolicyViolation}, {"duplicate-rt", 4, oauth.InvalidProviderResponse},
	} {
		t.Run(row.name, func(t *testing.T) {
			reply.Store(row.mode)
			t.Cleanup(func() { reply.Store(0) })
			count, before := crypto.seals.Load(), wire.Load()
			out, h, e := c.ExchangeAndCustody(ctx, key, request)
			checkFailure(t, e, row.kind, oauth.AmbiguousOutcome)
			if !out.Token.Empty() || h != (oauth.ExchangeCustodyReceipt{}) || crypto.seals.Load() != count || wire.Load() != before+1 {
				t.Fatal("invalid result crossed boundary or was replayed")
			}
		})
	}
	t.Run("synthetic-policy-refuses-unapproved-pair", func(t *testing.T) {
		bad := request
		bad.Actor.Value = oauth.NewSecret(rand.Text())
		count, before := crypto.seals.Load(), wire.Load()
		out, h, e := c.ExchangeAndCustody(ctx, key, bad)
		checkFailure(t, e, oauth.InvalidGrant, oauth.ProviderRejected)
		if !out.Token.Empty() || h != (oauth.ExchangeCustodyReceipt{}) || crypto.seals.Load() != count || wire.Load() != before+1 {
			t.Fatal("AS rejection treated as authorization")
		}
	})
	t.Run("protector-failure-no-result-or-replay", func(t *testing.T) {
		crypto.outage.Store(true)
		t.Cleanup(func() { crypto.outage.Store(false) })
		before := wire.Load()
		out, h, e := c.ExchangeAndCustody(ctx, key, request)
		checkFailure(t, e, oauth.AmbiguousOperation, oauth.AmbiguousOutcome)
		if !out.Token.Empty() || h != (oauth.ExchangeCustodyReceipt{}) || wire.Load() != before+1 {
			t.Fatal("failed seal escaped or retried")
		}
	})
	t.Run("expiry-and-explicit-bounds", func(t *testing.T) {
		p := policy
		p.Retention = 0
		if _, err := oauth.NewExchangeCustodian(x, protector, p); err == nil {
			t.Fatal("missing retention accepted")
		}
		p.Retention = oauth.MaxExchangeCustodyRetention + time.Second
		if _, err := oauth.NewExchangeCustodian(x, protector, p); err == nil {
			t.Fatal("excessive retention accepted")
		}
		p.Retention = 250 * time.Millisecond
		bounded, e := oauth.NewExchangeCustodian(x, protector, p)
		if e != nil {
			t.Fatal(e)
		}
		_, h, e := bounded.ExchangeAndCustody(ctx, key, request)
		if e != nil {
			t.Fatal(e)
		}
		time.Sleep(p.Retention)
		before := crypto.opens.Load()
		if bounded.Verify(ctx, key, h) == nil || crypto.opens.Load() != before || bounded.Discard(ctx, key, h) != nil {
			t.Fatal("expired receipt was usable")
		}
	})
}
