package lifecycle_test

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	oauth "github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
)

type localProtection struct{ a cipher.AEAD }

func (p localProtection) Protect(_ context.Context, aad, plain []byte) ([]byte, error) {
	return p.a.Seal(nil, nil, plain, aad), nil
}

func (p localProtection) Open(_ context.Context, aad, data []byte) ([]byte, error) {
	return p.a.Open(nil, nil, data, aad)
}

var _ lifecycle.KeyProtector = localProtection{}

// Test through public APIs only, with a loopback synthetic authorization server.
// No store adapter, refresh dispatch, real credentials or provider is used.
func Test05E03APublicContractRoundTrip(t *testing.T) {
	ctx := context.Background()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"synthetic-ephemeral","refresh_token":"synthetic-protected","token_type":"Bearer"}`))
	}))
	defer server.Close()
	root := filepath.Join(t.TempDir(), "fixture-root.pem")
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	const redirect = "https://app.fixture.example/callback"
	ref, err := oauth.NewCredentialRef("synthetic-reference")
	if err != nil {
		t.Fatal(err)
	}
	newOps := func(issuer string) (oauth.Config, *oauth.Operations) {
		t.Helper()
		p, err := oauth.NewProfile(oauth.ProfileSpec{ID: "fixture", Protocol: oauth.OAuth2, Issuer: issuer,
			TokenURL: server.URL + "/token", AuthorizationURL: server.URL + "/authorize", AllowedOrigins: []string{server.URL},
			Grants: []oauth.Grant{oauth.AuthorizationCode, oauth.RefreshToken}, ClientAuthentication: []oauth.AuthMethod{oauth.ClientSecretBasic},
			Scopes: []string{"read"}, PKCES256: true})
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := oauth.NewConfig(p, oauth.ClientIdentity{ID: "fixture-client", RedirectURIs: []string{redirect}}, oauth.ClientAuth{Method: oauth.ClientSecretBasic, Credential: ref}, time.Second*2)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := oauth.NewOperations(cfg, func(context.Context, oauth.CredentialRef) (oauth.Secret, error) {
			return oauth.NewSecret("synthetic-fixture"), nil
		}, oauth.OperationOptions{RootCAFile: root})
		if err != nil {
			t.Fatal(err)
		}
		return cfg, ops
	}
	key := make([]byte, 32)
	rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	noIssuer, legacy := newOps("")
	if noIssuer.Profile().Issuer() != "" {
		t.Fatal("baseline semantics changed")
	}
	if _, err := oauth.NewBoundGrantCodec(legacy, "cfg", "policy", localProtection{a}); !errors.Is(err, oauth.ErrGrantContext) {
		t.Fatal("no pinned issuer accepted")
	}
	cfg, ops := newOps(server.URL)
	codec, err := oauth.NewBoundGrantCodec(ops, "cfg", "policy", localProtection{a})
	if err != nil {
		t.Fatal(err)
	}
	const verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
	hash := sha256.Sum256([]byte(verifier))
	auth, err := cfg.BindAuthorizationS256(redirect, []string{"read"}, "", base64.RawURLEncoding.EncodeToString(hash[:]))
	if err != nil {
		t.Fatal(err)
	}
	grantKey := oauth.GrantKey{Tenant: "fixture-tenant", Namespace: "users", Principal: "fixture-principal", GrantID: "fixture-new-grant"}
	capability, at, err := codec.Acquire(ctx, grantKey, oauth.AcquisitionRequest{Grant: oauth.AuthorizationCode, Authorization: auth,
		Scopes: []string{"read"}, RedirectURI: redirect, Code: oauth.NewSecret("synthetic-code"), PKCEVerifier: oauth.NewSecret(verifier)})
	if err != nil || at.Empty() {
		t.Fatal(err)
	}
	initial, err := lifecycle.Register(capability, time.Now().Add(time.Hour))
	if err != nil || initial.State() != lifecycle.Active || !initial.Metadata().ExpiresAt.IsZero() {
		t.Fatal(err)
	}
	envelope, err := codec.Seal(ctx, capability)
	if err != nil {
		t.Fatal(err)
	}
	row, err := oauth.NewGrantEnvelope(envelope.Ciphertext())
	if err != nil {
		t.Fatal(err)
	}
	_, recreated := newOps(server.URL)
	reading, err := oauth.NewBoundGrantCodec(recreated, "cfg", "policy", localProtection{a})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := reading.Open(ctx, grantKey, "", initial.Guard().Generation, row)
	if err != nil {
		t.Fatal(err)
	}
	g, err := lifecycle.Restore(grantKey, initial.Checkpoint(), opened)
	if err != nil || g.Metadata().Key != grantKey || g.Guard() != initial.Guard() {
		t.Fatal(err)
	}
	other := grantKey
	other.Principal = "other-principal"
	if _, err := lifecycle.Restore(other, initial.Checkpoint(), opened); !errors.Is(err, lifecycle.ErrProvenance) {
		t.Fatal("foreign proof accepted")
	}
}
