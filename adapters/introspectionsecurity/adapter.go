package introspectionsecurity

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

type bearerKey struct{}

// WithBearerEvidence attaches opaque evidence to the private request context.
// Compose with securityhttp.Bearer so the business context does not inherit it.
func WithBearerEvidence(ctx context.Context, token string) (context.Context, error) {
	if ctx == nil {
		return nil, security.ErrInvalidRequest
	}
	if !validBearer(token, evidenceLimit) {
		return nil, security.ErrUnauthenticated
	}
	return context.WithValue(ctx, bearerKey{}, token), nil
}

func validBearer(s string, limit int) bool {
	if s == "" || len(s) > limit {
		return false
	}
	payload := strings.TrimRight(s, "=")
	if payload == "" {
		return false
	}
	for _, c := range payload {
		if !asciiAlphaNum(c) && !strings.ContainsRune("-._~+/", c) {
			return false
		}
	}
	return true
}

func canceled(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(security.ErrUnavailable, err)
	}
	return nil
}

// Authenticate delegates each accepted token independently. Only validated
// identities are returned; remote bodies and transport details never escape.
func (a *Adapter) Authenticate(parent context.Context) (security.Identity, error) {
	var zero security.Identity
	if parent == nil {
		return zero, security.ErrInvalidRequest
	}
	if a == nil || a.client == nil {
		return zero, security.ErrInvalidConfiguration
	}
	if err := canceled(parent); err != nil {
		return zero, err
	}
	a.mu.Lock()
	closed := a.closed
	a.mu.Unlock()
	if closed {
		return zero, security.ErrUnavailable
	}
	token, _ := parent.Value(bearerKey{}).(string)
	if !validBearer(token, a.cfg.MaxTokenBytes) {
		return zero, security.ErrUnauthenticated
	}
	ctx, cancel := context.WithTimeout(parent, a.cfg.Timeout)
	defer cancel()
	stop := context.AfterFunc(a.lifetime, cancel)
	defer stop()

	raw, err := secureconfig.ReadSecretFile("client_secret", a.cfg.SecretFile, secureconfig.FileOptions{MaxBytes: maxSecretBytes})
	if err != nil || len(bytes.TrimSpace(raw)) == 0 || bytes.IndexByte(raw, 0) >= 0 {
		clear(raw)
		if err := canceled(ctx); err != nil {
			return zero, err
		}
		return zero, security.ErrUnavailable
	}
	secret := url.QueryEscape(string(raw))
	clear(raw)
	values := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return zero, security.ErrUnavailable
	}
	req.GetBody = nil // no application retries or deliberate body replay
	req.SetBasicAuth(url.QueryEscape(a.cfg.ClientID), secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	a.mu.Lock()
	closed = a.closed
	a.mu.Unlock()
	if closed {
		return zero, security.ErrUnavailable
	}
	if err := canceled(ctx); err != nil {
		return zero, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		if e := canceled(ctx); e != nil {
			return zero, e
		}
		return zero, security.ErrUnavailable
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 || err != nil || media != "application/json" ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > int64(a.cfg.MaxResponseBytes) {
		return zero, security.ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(a.cfg.MaxResponseBytes)+1))
	if err != nil || len(body) > a.cfg.MaxResponseBytes {
		if e := canceled(ctx); e != nil {
			return zero, e
		}
		return zero, security.ErrUnavailable
	}
	id, err := a.validate(body)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return zero, security.ErrUnavailable
	}
	if e := canceled(ctx); e != nil {
		return zero, e
	}
	return id, err
}
