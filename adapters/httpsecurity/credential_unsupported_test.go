//go:build !linux || android

package httpsecurity_test

import (
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	hs "github.com/yuyaiq/yuyaiq-backend-framework/adapters/httpsecurity"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

func TestFileCredentialUnsupportedFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "technical-value")
	if err := os.WriteFile(path, []byte("fixture-first"), 0600); err != nil {
		t.Fatal(err)
	}
	source := hs.FileCredential(path)
	if value, err := source(t.Context()); value != "" || err != security.ErrUnavailable {
		t.Fatal("unsupported file source did not fail closed")
	}
	p := newPKI(t)
	var calls atomic.Int32
	srv := start(t, p, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		identityResponse(w, "issuer", "one", "north", "human")
	}), false, false, false, false)
	c := configuration(srv.URL, p.path, "issuer", hs.JSONDecision)
	c.RequireTechnicalCredential = true
	c.Operation.ForwardBearer = true
	_, b := compose(t, c, source, caps)
	if ctx, err := b.Authenticate(evidence(t, t.Context(), fixtureBearer)); ctx != nil || err != security.ErrUnavailable || calls.Load() != 0 {
		t.Fatal("unsupported file credential reached authority or returned identity")
	}
}
