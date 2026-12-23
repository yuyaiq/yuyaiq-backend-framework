package cryptoprotection

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type fault string

func (f fault) Error() string         { return "fixture plaintext cannot appear in normalized failure" }
func (f fault) CryptoFailure() string { return string(f) }

type localFixture struct{ key cipher.AEAD }

func fixture(t testing.TB) *localFixture {
	t.Helper()
	var k [32]byte
	if _, e := rand.Read(k[:]); e != nil {
		t.Fatal(e)
	}
	c, e := aes.NewCipher(k[:])
	if e != nil {
		t.Fatal(e)
	}
	a, e := cipher.NewGCMWithRandomNonce(c)
	if e != nil {
		t.Fatal(e)
	}
	return &localFixture{a}
}
func (f *localFixture) Seal(_ context.Context, _ string, p, a []byte) (uint32, []byte, error) {
	return 1, f.key.Seal(nil, nil, p, a), nil
}
func (f *localFixture) Open(_ context.Context, _ string, v uint32, p, a []byte) ([]byte, error) {
	if v != 1 || len(p) < f.key.Overhead() {
		return nil, fault("rejected")
	}
	text, e := f.key.Open(nil, nil, p, a)
	if e != nil {
		return nil, fault("rejected")
	}
	return text, nil
}
func (f *localFixture) Rewrap(ctx context.Context, k string, v uint32, p, a []byte) (uint32, []byte, error) {
	text, e := f.Open(ctx, k, v, p, a)
	if e != nil {
		return 0, nil, e
	}
	return f.Seal(ctx, k, text, a)
}
func bind() Binding {
	return Binding{Purpose: "archive", Application: "documents", Object: "example-42", Scope: "region-A", Contract: "1"}
}
func engine(t testing.TB) *Engine {
	t.Helper()
	e, err := New(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAuthenticateContextAndCiphertext(t *testing.T) {
	e := engine(t)
	b := bind()
	msg := []byte("synthetic content only")
	obj, err := e.Seal(t.Context(), "archive", b, msg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := obj.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	copyRaw := bytes.Clone(raw)
	parsed, err := ParseEnvelope(copyRaw)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, msg) || parsed.KeyReference() != "archive" || parsed.KeyVersion() != 1 {
		t.Fatal("unexpected protected representation")
	}
	clear(copyRaw)
	recovered, err := e.Open(t.Context(), "archive", b, parsed)
	if err != nil || !bytes.Equal(recovered, msg) {
		t.Fatal("aliasing or incorrect recovery", err)
	}
	for n, wrong := range []Binding{
		{"search", b.Application, b.Object, b.Scope, b.Contract},
		{b.Purpose, "billing", b.Object, b.Scope, b.Contract},
		{b.Purpose, b.Application, "another", b.Scope, b.Contract},
		{b.Purpose, b.Application, b.Object, "region-B", b.Contract},
		{b.Purpose, b.Application, b.Object, b.Scope, "2"},
	} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			plain, err := e.Open(t.Context(), "archive", wrong, parsed)
			if !errors.Is(err, ErrRejected) || plain != nil {
				t.Fatal("accepted wrong binding")
			}
			p, err := e.Rewrap(t.Context(), "archive", wrong, parsed)
			if !errors.Is(err, ErrRejected) || p.KeyVersion() != 0 {
				t.Fatal("returned rewrap on wrong binding")
			}
		})
	}
	raw[len(raw)-1] ^= 1
	bad, err := ParseEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := e.Open(t.Context(), "archive", b, bad); !errors.Is(err, ErrRejected) || out != nil {
		t.Fatal("accepted tampering")
	}
	if _, err := e.Open(t.Context(), "different", b, parsed); !errors.Is(err, ErrKey) {
		t.Fatal("accepted mismatched expected key")
	}
	valid, err := e.Rewrap(t.Context(), "archive", b, parsed)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err = e.Open(t.Context(), "archive", b, valid)
	if err != nil || !bytes.Equal(msg, recovered) {
		t.Fatal("rewrap mismatch")
	}
}

func TestCanonicalContextLengthEncoding(t *testing.T) {
	b := bind()
	b.Purpose, b.Application = "ab", "c"
	l, e := bindingData("k", b)
	if e != nil {
		t.Fatal(e)
	}
	b.Purpose, b.Application = "a", "bc"
	r, e := bindingData("k", b)
	if e != nil || bytes.Equal(l, r) {
		t.Fatal("ambiguous context")
	}
	b.Application = ""
	if _, e := bindingData("k", b); !errors.Is(e, ErrInput) {
		t.Fatal("empty context field accepted")
	}
}
func TestEnvelopeRejectsInvalidForms(t *testing.T) {
	e := engine(t)
	obj, err := e.Seal(t.Context(), "archive", bind(), []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := obj.MarshalBinary()
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(bytes.Clone(raw), 0), append([]byte("wrong"), raw[5:]...)} {
		if _, err := ParseEnvelope(bad); err == nil {
			t.Fatal("bad envelope accepted")
		}
	}
	wrong := bytes.Clone(raw)
	wrong[4] = 255
	if _, err := ParseEnvelope(wrong); !errors.Is(err, ErrFormat) {
		t.Fatal("unknown format accepted")
	}
	binary.BigEndian.PutUint32(wrong[10:14], ^uint32(0))
	wrong[4] = 1
	if _, err := ParseEnvelope(wrong); !errors.Is(err, ErrLimit) {
		t.Fatal("oversize field not rejected")
	}
	if _, err := e.Seal(t.Context(), "archive", bind(), make([]byte, MaxPlaintext+1)); !errors.Is(err, ErrLimit) {
		t.Fatal("payload not bounded")
	}
}
func TestConcurrentAndCanceled(t *testing.T) {
	e := engine(t)
	for range 24 {
		t.Run("parallel", func(t *testing.T) {
			t.Parallel()
			p, err := e.Seal(t.Context(), "archive", bind(), []byte{42})
			if err != nil {
				t.Fatal(err)
			}
			data, err := e.Open(t.Context(), "archive", bind(), p)
			if err != nil || !bytes.Equal(data, []byte{42}) {
				t.Fatal("concurrency failure")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.Seal(ctx, "archive", bind(), []byte{1}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel was lost")
	}
	ctx, end := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer end()
	if _, err := e.Seal(ctx, "archive", bind(), []byte{1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("deadline was lost")
	}
}
func TestProviderFailureIsSanitized(t *testing.T) {
	marker := fault("rejected")
	if raw := safeError(t.Context(), marker); !errors.Is(raw, ErrRejected) || strings.Contains(raw.Error(), "plaintext") {
		t.Fatal("provider text escaped")
	}
	if _, err := New((*localFixture)(nil)); !errors.Is(err, ErrConfiguration) {
		t.Fatal("typed nil accepted")
	}
}
func FuzzParseEnvelope(f *testing.F) {
	f.Add([]byte{})
	e := engine(f)
	obj, err := e.Seal(f.Context(), "archive", bind(), []byte("fixture"))
	if err != nil {
		f.Fatal(err)
	}
	raw, _ := obj.MarshalBinary()
	f.Add(raw)
	f.Add(raw[:9])
	f.Fuzz(func(t *testing.T, input []byte) {
		p, err := ParseEnvelope(input)
		if err != nil {
			return
		}
		raw, err := p.MarshalBinary()
		if err != nil || !bytes.Equal(raw, input) {
			t.Fatal("parser accepted a noncanonical form")
		}
	})
}
func BenchmarkLocalFixtureProtectAndOpen(b *testing.B) {
	e := engine(b)
	data := make([]byte, 1024)
	binding := bind()
	b.ReportAllocs()
	for b.Loop() {
		p, err := e.Seal(b.Context(), "archive", binding, data)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := e.Open(b.Context(), "archive", binding, p); err != nil {
			b.Fatal(err)
		}
	}
}
