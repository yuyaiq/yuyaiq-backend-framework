// Package iamclient is the opt-in HTTPS authorization client for Products.
// It speaks the Products read-decision pilot contract, not the gateway's
// forward-auth endpoint. It has no database, JWT parser or policy engine.
package iamclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api"
)

var ErrUnavailable = errors.New("Products authority unavailable")

const maxDecisionBody = 256
const backendHeader = "X-Yuyaiq-Backend-Credential"

// CredentialSource obtains the Products backend credential from trusted
// configuration, for each request so the provider can rotate it.
type CredentialSource func(context.Context) (string, error)

type Config struct {
	Origin           string
	OperationPath    string
	ResourcePath     string
	IAMTenantID      string
	ProductsTenantID int64
	Timeout          time.Duration
	TrustRoots       *x509.CertPool
	Credential       CredentialSource
}

type Client struct {
	operation, resource string
	iamTenant           string
	productsTenant      int64
	timeout             time.Duration
	credential          CredentialSource
	http                *http.Client
}

func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		strings.ContainsAny(cfg.Origin, "?#") || !endpoint(cfg.OperationPath) || !endpoint(cfg.ResourcePath) ||
		cfg.OperationPath == cfg.ResourcePath || !canonicalUUID(cfg.IAMTenantID) || cfg.ProductsTenantID <= 0 ||
		cfg.Timeout <= 0 || cfg.Timeout > time.Second || cfg.Credential == nil {
		return nil, errors.New("invalid Products authority configuration")
	}

	var roots *x509.CertPool
	if cfg.TrustRoots != nil {
		roots = cfg.TrustRoots.Clone()
	}
	httpClient := &http.Client{
		Timeout:       cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrUnavailable },
		// Use the private endpoint directly, never a proxy inherited from env.
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
			TLSHandshakeTimeout: cfg.Timeout, MaxIdleConns: 8, MaxIdleConnsPerHost: 4,
			MaxResponseHeaderBytes: 8192, IdleConnTimeout: 30 * time.Second,
		},
	}
	u.Path = cfg.OperationPath
	operation := u.String()
	u.Path = cfg.ResourcePath
	return &Client{operation: operation, resource: u.String(), iamTenant: cfg.IAMTenantID, productsTenant: cfg.ProductsTenantID,
		timeout: cfg.Timeout, credential: cfg.Credential, http: httpClient}, nil
}

func (c *Client) CloseIdleConnections() { c.http.CloseIdleConnections() }

var _ products.AuthorizeProductRead = (&Client{}).Authorize

// Authorize fits products.ServeProductReadPilot. It obtains a fresh operation
// decision and returns a request-scoped exact-resource check. An exact ALLOW
// can only come from the separate resource endpoint.
func (c *Client) Authorize(ctx context.Context, bearer string) (tenant.Scope, products.ProductReadDecision, error) {
	body, err := c.call(ctx, c.operation, bearer, nil)
	if err != nil {
		return tenant.Scope{}, nil, err
	}
	var fields map[string]json.RawMessage
	var actor, iamTenant string
	if httpx.CheckJSON(body) != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 2 ||
		json.Unmarshal(fields["actor"], &actor) != nil || json.Unmarshal(fields["tenant"], &iamTenant) != nil ||
		!canonicalUUID(actor) || iamTenant != c.iamTenant {
		return tenant.Scope{}, nil, ErrUnavailable
	}
	scope := tenant.Scope{TenantID: c.productsTenant, CallerID: actor}
	return scope, func(ctx context.Context, ref string) (bool, error) {
		if !canonicalUUID(ref) {
			return false, ErrUnavailable
		}
		payload, _ := json.Marshal(struct {
			Ref string `json:"resourceRef"`
		}{Ref: ref})
		_, err := c.call(ctx, c.resource, bearer, payload)
		return err == nil, err
	}, nil
}

func (c *Client) call(ctx context.Context, endpoint, bearer string, payload []byte) ([]byte, error) {
	if !printableCredential(bearer, 1, 8192) {
		return nil, products.ErrUnauthenticated
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	key, err := c.credential(ctx)
	if err != nil || ctx.Err() != nil || !printableCredential(key, 32, 512) {
		return nil, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(backendHeader, key)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return nil, products.ErrUnauthenticated
	case http.StatusForbidden:
		return nil, products.ErrForbidden
	case http.StatusOK:
	default:
		return nil, ErrUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxDecisionBody+1))
	if err != nil || ctx.Err() != nil || len(body) > maxDecisionBody {
		return nil, ErrUnavailable
	}
	if payload != nil {
		if len(body) != 0 {
			return nil, ErrUnavailable
		}
	} else {
		ct, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if err != nil || ct != "application/json" {
			return nil, ErrUnavailable
		}
	}
	return body, nil
}

func endpoint(p string) bool {
	if len(p) < 2 || len(p) > 256 || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for i := range len(p) {
		b := p[i]
		if !(b == '/' || b == '_' || b == '-' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9') {
			return false
		}
	}
	return true
}

func printableCredential(s string, minLength, maxLength int) bool {
	if len(s) < minLength || len(s) > maxLength {
		return false
	}
	for i := range len(s) {
		if s[i] <= 32 || s[i] >= 127 || s[i] == ',' {
			return false
		}
	}
	return true
}

func canonicalUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := range len(s) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if b := s[i]; !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}
