package oidcsecurity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

type verificationKey struct {
	algorithm string
	public    any
}
type keySet struct {
	keys  map[string]verificationKey
	until time.Time
}
type refresh struct{ done chan struct{} }

func (a *Adapter) key(ctx context.Context, kid, alg string) (*keySet, verificationKey, error) {
	if err := contextError(ctx); err != nil {
		return nil, verificationKey{}, err
	}
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, verificationKey{}, security.ErrUnavailable
	}
	now := time.Now()
	if s := a.snapshot; s != nil && now.Before(s.until) {
		if k, exists := s.keys[kid]; exists {
			a.mu.Unlock()
			if k.algorithm != alg {
				return nil, verificationKey{}, security.ErrUnauthenticated
			}
			return s, k, nil
		}
	}
	work := a.job
	if work == nil && !now.Before(a.nextRefresh) {
		work = &refresh{done: make(chan struct{})}
		a.job = work
		// The worker is owned by the adapter. It cannot see request credentials
		// or values, and canceling one consumer cannot cancel other consumers.
		go a.refresh(work)
	}
	if work == nil {
		s, k, err := a.afterRefresh(kid, alg)
		a.mu.Unlock()
		return s, k, err
	}
	a.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, verificationKey{}, contextError(ctx)
	case <-a.lifetime.Done():
		return nil, verificationKey{}, security.ErrUnavailable
	case <-work.done:
	}
	if err := contextError(ctx); err != nil {
		return nil, verificationKey{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.afterRefresh(kid, alg)
}

// afterRefresh is read with mu held. No caller tries twice for one token.
func (a *Adapter) afterRefresh(kid, alg string) (*keySet, verificationKey, error) {
	s := a.snapshot
	if a.closed || s == nil || !time.Now().Before(s.until) {
		return nil, verificationKey{}, security.ErrUnavailable
	}
	k, exists := s.keys[kid]
	if exists && k.algorithm == alg {
		return s, k, nil
	}
	if !exists && a.lastFailed {
		return nil, verificationKey{}, security.ErrUnavailable
	}
	return nil, verificationKey{}, security.ErrUnauthenticated
}

func (a *Adapter) refresh(work *refresh) {
	ctx, cancel := context.WithTimeout(a.lifetime, a.cfg.Timeout)
	defer cancel()
	keys, err := a.fetchKeys(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastFailed = err != nil
	if !a.closed && err == nil && ctx.Err() == nil {
		a.snapshot = &keySet{keys: keys, until: time.Now().Add(a.cfg.KeyTTL)}
	}
	a.nextRefresh = time.Now().Add(a.cfg.RefreshMinInterval)
	a.job = nil
	close(work.done)
}

func (a *Adapter) fetchKeys(ctx context.Context) (map[string]verificationKey, error) {
	meta, err := a.fetch(ctx, a.metadata)
	if err != nil {
		return nil, err
	}
	iss, iok := field(meta, "issuer", 2048)
	uri, uok := field(meta, "jwks_uri", 2048)
	if !iok || !uok || iss != a.cfg.Issuer || uri != a.jwks {
		return nil, security.ErrUnavailable
	}
	provided, err := a.fetch(ctx, a.jwks)
	if err != nil {
		return nil, err
	}
	var entries []json.RawMessage
	if json.Unmarshal(provided["keys"], &entries) != nil || entries == nil || len(entries) > 64 {
		return nil, security.ErrUnavailable
	}
	all := map[string]verificationKey{}
	seen := map[string]bool{}
	for _, raw := range entries {
		fields, err := object(raw)
		if err != nil {
			return nil, security.ErrUnavailable
		}
		kid, ok := field(fields, "kid", 128)
		if !ok || seen[kid] {
			return nil, security.ErrUnavailable
		}
		seen[kid] = true
		for _, private := range []string{"k", "d", "p", "q", "dp", "dq", "qi", "oth"} {
			if _, present := fields[private]; present {
				return nil, security.ErrUnavailable
			}
		}
		if _, present := fields["use"]; present {
			use, ok := field(fields, "use", 8)
			if !ok || (use != "enc" && use != "sig") {
				return nil, security.ErrUnavailable
			}
			if use == "enc" {
				continue
			}
		}
		if ops, present := fields["key_ops"]; present {
			var list []string
			if json.Unmarshal(ops, &list) != nil || len(list) != 1 || list[0] != "verify" {
				return nil, security.ErrUnavailable
			}
		}
		declared, ok := field(fields, "alg", 16)
		if _, present := fields["alg"]; present {
			if !ok {
				return nil, security.ErrUnavailable
			}
			if !a.allows(declared) {
				continue
			}
		}
		var item jose.JSONWebKey
		if json.Unmarshal(raw, &item) != nil || !item.IsPublic() {
			return nil, security.ErrUnavailable
		}
		supports := func(string) bool { return false }
		switch key := item.Key.(type) {
		case *rsa.PublicKey:
			if key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 || key.E < 65537 || key.E%2 == 0 {
				return nil, security.ErrUnavailable
			}
			supports = func(s string) bool { return s == "RS256" || s == "PS256" }
		case *ecdsa.PublicKey:
			if key.Curve != elliptic.P256() {
				return nil, security.ErrUnavailable
			}
			supports = func(s string) bool { return s == "ES256" }
		default:
			continue
		}
		if declared != "" {
			if !supports(declared) {
				return nil, security.ErrUnavailable
			}
		} else {
			for _, a := range a.algorithms {
				if supports(string(a)) {
					if declared != "" {
						return nil, security.ErrUnavailable
					} // each key gets exactly one algorithm
					declared = string(a)
				}
			}
			if declared == "" {
				continue
			}
		}
		all[kid] = verificationKey{algorithm: declared, public: item.Key}
	}
	// A valid empty or changed set is authoritative; never merge in retired keys.
	return all, nil
}

func (a *Adapter) fetch(ctx context.Context, destination string) (map[string]json.RawMessage, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, destination, nil)
	if e != nil {
		return nil, security.ErrUnavailable
	}
	req.Header.Set("Accept", "application/json, application/jwk-set+json")
	resp, e := a.client.Do(req)
	if e != nil {
		return nil, security.ErrUnavailable
	}
	defer resp.Body.Close()
	kind, _, e := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || e != nil || len(resp.Header.Values("Content-Type")) != 1 ||
		(kind != "application/json" && kind != "application/jwk-set+json") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > int64(a.cfg.MaxResponseBytes) {
		return nil, security.ErrUnavailable
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, int64(a.cfg.MaxResponseBytes)+1))
	if e != nil || len(data) > a.cfg.MaxResponseBytes || len(resp.Trailer) > 0 {
		return nil, security.ErrUnavailable
	}
	obj, e := object(data)
	if e != nil {
		return nil, security.ErrUnavailable
	}
	return obj, nil
}
