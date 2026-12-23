// Package baox provides optional OpenBao AppRole authentication, KV v2 reads
// and PostgreSQL credential leases. It does not configure secrets or IAM policy.
package baox

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

const maxResponseBytes = 1 << 20

// Config names the trusted HTTPS origin and mounts. It never reads process
// environment. A supplied HTTPClient may supply verified root CAs through
// its *http.Transport; networking and redirect controls remain adapter-owned.
type Config struct {
	Endpoint, AuthMount, Mount string
	HTTPClient                 *http.Client
	Timeout                    time.Duration
}

// Credentials are caller-provided AppRole credentials. The adapter uses them
// once, during New, and never retains them for automatic reauthentication.
type Credentials struct{ RoleID, SecretID string }

var (
	ErrConfig         = errors.New("invalid OpenBao configuration")
	ErrAuthentication = errors.New("OpenBao authentication failed")
	ErrPermission     = errors.New("OpenBao permission denied")
	ErrNotFound       = errors.New("OpenBao secret not found")
	ErrUnavailable    = errors.New("OpenBao operation unavailable")
	ErrExpired        = errors.New("OpenBao token expired")
	ErrClosed         = errors.New("OpenBao reader closed")
)

func validate(cfg Config) (*url.URL, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(cfg.Endpoint, "#") ||
		u.RawPath != "" || (u.Path != "" && u.Path != "/") ||
		cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second ||
		!validPath(cfg.AuthMount) || !validPath(cfg.Mount) {
		return nil, ErrConfig
	}
	if port := u.Port(); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return nil, ErrConfig
		}
	}
	u.Path = ""
	return u, nil
}

// validPath only accepts canonical path segments; no query, URL escapes,
// empty segments or traversal are ever handed to the upstream SDK.
func validPath(value string) bool {
	if value == "" || len(value) > 512 {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
		for _, ch := range segment {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
				ch == '_' || ch == '-' || ch == '.') {
				return false
			}
		}
	}
	return true
}

func wireClient(cfg Config, origin *url.URL) (*bao.Client, *http.Transport, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	timeout := cfg.Timeout
	if input := cfg.HTTPClient; input != nil {
		provided, ok := input.Transport.(*http.Transport)
		// A transport can replace hostname verification entirely. Accept only
		// conventional verified root configuration, not executable hooks.
		if !ok || provided == nil || input.Jar != nil || input.CheckRedirect != nil ||
			provided.Dial != nil || provided.DialContext != nil || provided.DialTLS != nil ||
			provided.DialTLSContext != nil || len(provided.TLSNextProto) != 0 {
			return nil, nil, ErrConfig
		}
		if input.Timeout > 0 && input.Timeout < timeout {
			timeout = input.Timeout
		}
		if tlsInput := provided.TLSClientConfig; tlsInput != nil {
			if tlsInput.InsecureSkipVerify || tlsInput.VerifyConnection != nil || tlsInput.VerifyPeerCertificate != nil ||
				tlsInput.GetClientCertificate != nil || len(tlsInput.Certificates) != 0 ||
				(tlsInput.ServerName != "" && tlsInput.ServerName != origin.Hostname()) ||
				(tlsInput.MaxVersion != 0 && tlsInput.MaxVersion < tls.VersionTLS12) {
				return nil, nil, ErrConfig
			}
			if tlsInput.RootCAs != nil {
				tlsCfg.RootCAs = tlsInput.RootCAs.Clone()
			}
			if tlsInput.MinVersion > tlsCfg.MinVersion {
				tlsCfg.MinVersion = tlsInput.MinVersion
			}
			tlsCfg.MaxVersion = tlsInput.MaxVersion
			if tlsCfg.MaxVersion != 0 && tlsCfg.MaxVersion < tlsCfg.MinVersion {
				return nil, nil, ErrConfig
			}
		}
	}
	transport := &http.Transport{
		DialContext:     (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig: tlsCfg, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns: 8, MaxIdleConnsPerHost: 8, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second,
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     boundedTransport{transport, origin.Host},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// DefaultConfig and default API NewClient read BAO/Vault variables.
	// Explicit DisableEnvironment also prevents environment token/namespace injection.
	sdk, err := bao.NewClient(&bao.Config{
		Address: origin.String(), HttpClient: client, Timeout: timeout,
		DisableEnvironment: true, DisableRedirects: true, MaxRetries: 0,
	})
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, ErrConfig
	}
	return sdk, transport, nil
}

type boundedTransport struct {
	transport *http.Transport
	host      string
}

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != t.host {
		return nil, ErrUnavailable
	}
	resp, err := t.transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400) || resp.ContentLength > maxResponseBytes {
		_ = resp.Body.Close()
		return nil, ErrUnavailable
	}
	if resp.StatusCode >= 400 {
		// Some SDK helpers parse a 404 body for metadata. Our read-only
		// contract never takes values or diagnostics from a failed request.
		_ = resp.Body.Close()
		resp.Body = http.NoBody
		resp.ContentLength = 0
	} else {
		resp.Body = boundedBody{&io.LimitedReader{R: resp.Body, N: maxResponseBytes}, resp.Body}
	}
	return resp, nil
}

type boundedBody struct {
	limit *io.LimitedReader
	io.Closer
}

func (b boundedBody) Read(p []byte) (int, error) {
	if len(p) > 0 && b.limit.N == 0 {
		return 0, ErrUnavailable
	}
	return b.limit.Read(p)
}
