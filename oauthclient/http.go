package oauthclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

// HTTPS is a bounded wire primitive for trusted future adapters. It does not
// encode grants, load OAuth credentials, parse metadata, or interpret replies.
type HTTPS struct {
	cfg    Config
	client *http.Client
}

// NewHTTPS does not connect, resolve DNS, or read OAuth credentials.
// rootCAFile is optional; use an operator-managed trust bundle for private PKI.
func NewHTTPS(cfg Config, rootCAFile string) (*HTTPS, error) {
	if cfg.profile.id == "" {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	tr, err := tlsconfig.Transport(tlsconfig.ClientConfig{RootCAFile: rootCAFile})
	if err != nil {
		return nil, NewFailure(InvalidConfiguration, NotDispatched)
	}
	// A single fresh HTTP/1.1 connection avoids both replay on a reused
	// connection and HTTP/2 stream retries. No proxy, jar, or redirects.
	tr.DisableKeepAlives = true
	tr.ForceAttemptHTTP2 = false
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	client := &http.Client{Transport: tr, Timeout: cfg.timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return NewFailure(TrustPolicyViolation, UnknownOutcome)
		},
	}
	return &HTTPS{cfg: cfg, client: client}, nil
}

// Do sends only to the exact configured token/revocation POST or discovery
// GET destination. The adapter must validate the response and close the body.
// Raw response content is sensitive and must not be logged.
func (h *HTTPS) Do(req *http.Request) (*http.Response, error) {
	bad := NewFailure(TrustPolicyViolation, NotDispatched)
	if h == nil || h.client == nil || req == nil || req.URL == nil ||
		req.RequestURI != "" || req.Host != "" && req.Host != req.URL.Host ||
		req.URL.User != nil || req.URL.Opaque != "" || req.URL.Fragment != "" || req.URL.RawFragment != "" ||
		len(req.Trailer) != 0 || len(req.TransferEncoding) != 0 {
		return nil, bad
	}
	u, _, ok := endpointURL(req.URL.String())
	if !ok {
		return nil, bad
	}
	post := req.Method == http.MethodPost
	if post {
		t, _ := h.cfg.profile.Endpoint(TokenEndpoint)
		r, _ := h.cfg.profile.Endpoint(RevocationEndpoint)
		if u.String() != t && u.String() != r {
			return nil, bad
		}
		if req.Body == nil || req.Body == http.NoBody {
			return nil, bad
		}
	} else {
		d, enabled := h.cfg.profile.Endpoint(DiscoveryEndpoint)
		if req.Method != http.MethodGet || !enabled || u.String() != d ||
			req.Body != nil && req.Body != http.NoBody || req.ContentLength != 0 {
			return nil, bad
		}
	}
	clean := req.Clone(req.Context())
	clean.URL = u
	clean.Host = ""
	clean.Close = true
	clean.GetBody = nil
	clean.Header = make(http.Header)
	for k, vs := range req.Header {
		name := http.CanonicalHeaderKey(k)
		if len(vs) != 1 || clean.Header.Get(name) != "" || strings.ContainsAny(vs[0], "\r\n\x00") ||
			strings.TrimSpace(vs[0]) != vs[0] || vs[0] == "" {
			return nil, bad
		}
		switch name {
		case "Accept":
			if vs[0] != "application/json" {
				return nil, bad
			}
		case "Content-Type":
			if !post || vs[0] != "application/x-www-form-urlencoded" {
				return nil, bad
			}
		case "Authorization":
			if !post || h.cfg.auth.Method != ClientSecretBasic || !strings.HasPrefix(vs[0], "Basic ") || len(vs[0]) <= 6 {
				return nil, bad
			}
		default:
			return nil, bad
		}
		clean.Header.Set(name, vs[0])
	}
	if post && clean.Header.Get("Content-Type") == "" {
		return nil, bad
	}
	if post && h.cfg.auth.Method == ClientSecretBasic {
		username, secret, ok := clean.BasicAuth()
		if !ok || username != url.QueryEscape(h.cfg.identity.ID) || secret == "" {
			return nil, NewFailure(InvalidCredentials, NotDispatched)
		}
	}
	if err := req.Context().Err(); err != nil {
		return nil, wireFailure(err, NotDispatched)
	}
	res, err := h.client.Do(clean)
	if err != nil {
		outcome := UnknownOutcome
		if post {
			outcome = AmbiguousOutcome
		}
		return nil, wireFailure(err, outcome)
	}
	// Mark even redirects without a Location as rejected. Avoid reflecting
	// any Location or provider body in the error.
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		_ = res.Body.Close()
		outcome := UnknownOutcome
		if post {
			outcome = AmbiguousOutcome
		}
		return nil, NewFailure(TrustPolicyViolation, outcome)
	}
	res.Request = nil // never return the credential-bearing request
	outcome := UnknownOutcome
	if post {
		outcome = AmbiguousOutcome
	}
	res.Body = safeBody{res.Body, outcome}
	return res, nil
}

func wireFailure(err error, outcome Outcome) Failure {
	var failure Failure
	switch {
	case errors.As(err, &failure) && failure.Kind() == TrustPolicyViolation:
		return NewFailure(TrustPolicyViolation, outcome)
	case errors.Is(err, context.Canceled):
		return NewFailure(Canceled, outcome)
	case errors.Is(err, context.DeadlineExceeded):
		return NewFailure(Timeout, outcome)
	default:
		return NewFailure(ProviderUnavailable, outcome)
	}
}

type safeBody struct {
	body    io.ReadCloser
	outcome Outcome
}

func (b safeBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if err == nil || errors.Is(err, io.EOF) {
		return n, err
	}
	return n, wireFailure(err, b.outcome)
}
func (b safeBody) Close() error {
	if err := b.body.Close(); err != nil {
		return wireFailure(err, b.outcome)
	}
	return nil
}
