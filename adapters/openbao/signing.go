package baox

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
)

// RS256Signer is an opt-in Transit signer pinned to one non-exportable
// version. It requires read on its key metadata and update on its sign path,
// not access to key administration or export.
type RS256Signer struct {
	client  *Transit
	key     string
	version uint32
	public  rsa.PublicKey
}

func (*RS256Signer) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte("[OpenBao RS256 signer]")) }

func NewRS256Signer(ctx context.Context, c *Client, mount, key string, version uint32) (*RS256Signer, error) {
	if ctx == nil || c == nil || !transitSegment(mount) || !transitSegment(key) || version == 0 {
		return nil, ErrConfig
	}
	t := &Transit{client: c, mount: mount}
	m, err := t.call(ctx, "keys", key, nil)
	if err != nil {
		return nil, err
	}
	if (m["type"] != "rsa-2048" && m["type"] != "rsa-3072" && m["type"] != "rsa-4096") ||
		m["exportable"] != false || m["allow_plaintext_backup"] != false || m["deletion_allowed"] != false {
		return nil, ErrConfig
	}
	keys, _ := m["keys"].(map[string]any)
	entry, _ := keys[strconv.FormatUint(uint64(version), 10)].(map[string]any)
	encoded, _ := entry["public_key"].(string)
	block, _ := pem.Decode([]byte(encoded))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, ErrConfig
	}
	keyMaterial, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, ErrConfig
	}
	pub, ok := keyMaterial.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 || pub.N.BitLen() > 4096 {
		return nil, ErrConfig
	}
	return &RS256Signer{client: t, key: key, version: version, public: *pub}, nil
}

// PublicKeyDER returns a copy of the public registration material only.
func (s *RS256Signer) PublicKeyDER() ([]byte, error) {
	if s == nil {
		return nil, ErrConfig
	}
	return x509.MarshalPKIXPublicKey(&s.public)
}

// Sign returns a raw PKCS #1 v1.5 SHA-256 signature, not an OpenBao envelope.
func (s *RS256Signer) Sign(ctx context.Context, input []byte) ([]byte, error) {
	if s == nil || ctx == nil || len(input) == 0 || len(input) > 4096 {
		return nil, ErrConfig
	}
	out, err := s.client.call(ctx, "sign", s.key, map[string]any{
		"input":       base64.StdEncoding.EncodeToString(input),
		"key_version": s.version, "hash_algorithm": "sha2-256", "signature_algorithm": "pkcs1v15",
	})
	if err != nil {
		return nil, err
	}
	raw, _ := out["signature"].(string)
	encoded, ok := strings.CutPrefix(raw, "vault:v"+strconv.FormatUint(uint64(s.version), 10)+":")
	if !ok || len(encoded) > base64.StdEncoding.EncodedLen(s.public.Size()) {
		return nil, transitResponse
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(encoded)
	digest := sha256.Sum256(input)
	if err != nil || rsa.VerifyPKCS1v15(&s.public, crypto.SHA256, digest[:], sig) != nil {
		return nil, transitResponse
	}
	return sig, nil
}
