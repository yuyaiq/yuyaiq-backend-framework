package oauthclient

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactionAndErrors(t *testing.T) {
	const marker = "local_fixture_sensitive_marker"
	sec := NewSecret(marker)
	ref, err := NewCredentialRef(marker)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Reveal() != marker || ref.ReferenceID() != marker {
		t.Fatal("explicit handoff failed")
	}
	m := struct {
		private   Secret
		Output    TokenResponse
		Reference CredentialRef
	}{sec, TokenResponse{AccessToken: sec, RefreshToken: sec, IDToken: sec}, ref}
	for _, fmtVerb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%w"} {
		if strings.Contains(fmt.Sprintf(fmtVerb, m), marker) {
			t.Fatalf("sensitive serialization: %s", fmtVerb)
		}
	}
	b, err := json.Marshal(m)
	if err != nil || bytes.Contains(b, []byte(marker)) || !bytes.Contains(b, []byte("\"AccessToken\":null")) {
		t.Fatal("JSON redaction")
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("fixture", "secret", sec, "reference", ref, "nested", m)
	if strings.Contains(log.String(), marker) {
		t.Fatal("structured log disclosed material")
	}
	for kind := InvalidConfiguration; kind <= AmbiguousOperation; kind++ {
		f := NewFailure(kind, NotDispatched)
		if f.Kind() != kind || f.Error() == "" {
			t.Fatal("incorrect condition")
		}
	}
	e := NewFailure(Timeout, AmbiguousOutcome)
	if e.Outcome() != AmbiguousOutcome || NewFailure(AmbiguousOperation, NotDispatched).Outcome() != AmbiguousOutcome {
		t.Fatal("lost ambiguity")
	}
}
