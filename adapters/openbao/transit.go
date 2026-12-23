package baox

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	bao "github.com/openbao/openbao/api/v2"
)

const transitPlaintextLimit = 64 << 10
const transitCipherLimit = 128 << 10
const transitAADLimit = 1024

type transitFault string

func (f transitFault) Error() string         { return "OpenBao Transit: " + string(f) }
func (f transitFault) CryptoFailure() string { return string(f) }

const (
	transitKey         = transitFault("key")
	transitRejected    = transitFault("rejected")
	transitDenied      = transitFault("denied")
	transitResponse    = transitFault("response")
	transitLimit       = transitFault("limit")
	transitUnavailable = transitFault("unavailable")
)

// Transit composes with the existing AppRole client and its verified HTTPS
// transport. It never owns the lifecycle or administers provider keys.
type Transit struct {
	client *Client
	mount  string
	keys   map[string]string
}

// NewTransit preflights a fixed mapping of logical references to existing
// AES-GCM keys. Permit read of their metadata and update only on the three
// operation paths. Key configuration and prevention of deletion/recreation
// remain deployment trust requirements. The map is copied at construction.
func NewTransit(ctx context.Context, c *Client, mount string, keys map[string]string) (*Transit, error) {
	if c == nil || !transitSegment(mount) || len(keys) == 0 || len(keys) > 32 {
		return nil, ErrConfig
	}
	t := &Transit{client: c, mount: mount, keys: make(map[string]string, len(keys))}
	for ref, name := range keys {
		if !transitSegment(ref) || !transitSegment(name) {
			return nil, ErrConfig
		}
		t.keys[ref] = name
	}
	for _, name := range t.keys {
		data, e := t.call(ctx, "keys", name, nil)
		if e != nil {
			return nil, e
		}
		typ, _ := data["type"].(string)
		if (typ != "aes256-gcm96" && typ != "aes256-gcm") || data["derived"] != true {
			return nil, ErrConfig
		}
		// Nonconvergent provider AEAD with random nonces. Transit binds
		// context by deriving the AEAD key, not by its AAD parameter.
		for _, field := range []string{"convergent_encryption", "allow_plaintext_backup", "exportable", "deletion_allowed"} {
			if value, exists := data[field]; exists && value != false {
				return nil, ErrConfig
			}
		}
	}
	return t, nil
}

func transitSegment(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || i > 0 && (b == '-' || b == '_')) {
			return false
		}
	}
	return true
}

func (t *Transit) call(ctx context.Context, op, name string, params map[string]any) (map[string]any, error) {
	c := t.client
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	stop := context.AfterFunc(c.life, cancel)
	defer cancel()
	defer stop()
	if e := c.ready(ctx); e != nil {
		if errors.Is(e, context.Canceled) {
			return nil, context.Canceled
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		if errors.Is(e, ErrPermission) || errors.Is(e, ErrAuthentication) || errors.Is(e, ErrExpired) {
			return nil, transitDenied
		}
		return nil, transitUnavailable
	}
	path := t.mount + "/" + op + "/" + name
	var res *bao.Secret
	var e error
	if params == nil {
		res, e = c.sdk.Logical().ReadWithContext(ctx, path)
	} else {
		res, e = c.sdk.Logical().WriteWithContext(ctx, path, params)
	}
	if c.life.Err() != nil {
		return nil, transitUnavailable
	}
	if ectx := ctx.Err(); ectx != nil {
		return nil, ectx
	}
	if e != nil {
		var remote *bao.ResponseError
		if errors.As(e, &remote) {
			switch remote.StatusCode {
			case http.StatusBadRequest:
				return nil, transitRejected
			case http.StatusUnauthorized, http.StatusForbidden:
				return nil, transitDenied
			case http.StatusNotFound:
				return nil, transitKey
			}
		}
		if errors.Is(e, bao.ErrSecretNotFound) {
			return nil, transitKey
		}
		if errors.Is(e, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, transitUnavailable
	}
	if res == nil || res.Data == nil {
		if op == "keys" {
			return nil, transitKey
		}
		return nil, transitResponse
	}
	return res.Data, nil
}

func transitVersion(cipher []byte) (uint32, bool) {
	if len(cipher) == 0 || len(cipher) > transitCipherLimit {
		return 0, false
	}
	prefix, tail, ok := strings.Cut(string(cipher), ":")
	if !ok || prefix != "vault" {
		return 0, false
	}
	version, b64, ok := strings.Cut(tail, ":")
	if !ok || !strings.HasPrefix(version, "v") || len(version) < 2 || len(version) > 11 || len(b64) < 40 {
		return 0, false
	}
	n, e := strconv.ParseUint(version[1:], 10, 32)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != version[1:] {
		return 0, false
	}
	raw, e := base64.StdEncoding.Strict().DecodeString(b64)
	if e != nil || len(raw) < 29 || base64.StdEncoding.EncodeToString(raw) != b64 {
		return 0, false
	}
	return uint32(n), true
}

func (t *Transit) invoke(ctx context.Context, op, key string, v uint32, data, aad []byte) (map[string]any, error) {
	if t == nil || t.client == nil {
		return nil, transitUnavailable
	}
	name, ok := t.keys[key]
	if !ok {
		return nil, transitKey
	}
	if len(aad) == 0 || len(aad) > transitAADLimit {
		return nil, transitLimit
	}
	if len(data) == 0 || len(data) > transitCipherLimit {
		return nil, transitLimit
	}
	body := map[string]any{"context": base64.StdEncoding.EncodeToString(aad)}
	if op == "encrypt" {
		if len(data) > transitPlaintextLimit {
			return nil, transitLimit
		}
		body["plaintext"] = base64.StdEncoding.EncodeToString(data)
	} else {
		if actual, ok := transitVersion(data); !ok || actual != v {
			return nil, transitRejected
		}
		body["ciphertext"] = string(data)
	}
	return t.call(ctx, op, name, body)
}

func transitResult(r map[string]any, e error) (uint32, []byte, error) {
	if e != nil {
		return 0, nil, e
	}
	txt, ok := r["ciphertext"].(string)
	if !ok {
		return 0, nil, transitResponse
	}
	raw := []byte(txt)
	v, valid := transitVersion(raw)
	if !valid {
		return 0, nil, transitResponse
	}
	return v, raw, nil
}

func (t *Transit) Seal(ctx context.Context, key string, plaintext, aad []byte) (uint32, []byte, error) {
	return transitResult(t.invoke(ctx, "encrypt", key, 0, plaintext, aad))
}
func (t *Transit) Open(ctx context.Context, key string, v uint32, cipher, aad []byte) ([]byte, error) {
	r, e := t.invoke(ctx, "decrypt", key, v, cipher, aad)
	if e != nil {
		return nil, e
	}
	txt, ok := r["plaintext"].(string)
	if !ok || len(txt) > base64.StdEncoding.EncodedLen(transitPlaintextLimit) {
		return nil, transitResponse
	}
	plain, e := base64.StdEncoding.Strict().DecodeString(txt)
	if e != nil || len(plain) == 0 || len(plain) > transitPlaintextLimit || base64.StdEncoding.EncodeToString(plain) != txt {
		return nil, transitResponse
	}
	return plain, nil
}
func (t *Transit) Rewrap(ctx context.Context, key string, v uint32, cipher, aad []byte) (uint32, []byte, error) {
	now, p, e := transitResult(t.invoke(ctx, "rewrap", key, v, cipher, aad))
	if e != nil {
		return 0, nil, e
	}
	if now < v {
		return 0, nil, transitResponse
	}
	return now, p, nil
}
