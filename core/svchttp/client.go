// Package svchttp provides a bounded, one-origin outbound HTTP client.
// Authentication, including any service credentials, remains explicit.
package svchttp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

var (
	ErrConfig           = errors.New("invalid service HTTP configuration")
	ErrOrigin           = errors.New("service HTTP origin is not permitted")
	ErrInvalidRequest   = errors.New("invalid service HTTP request")
	ErrIdempotency      = errors.New("service HTTP request requires an explicit idempotency contract and a single key")
	ErrRedirect         = errors.New("service HTTP redirect blocked")
	ErrClosed           = errors.New("service HTTP client closed")
	ErrBusy             = errors.New("service HTTP in-flight limit reached")
	ErrTransport        = errors.New("service HTTP transport failure")
	ErrTLS              = errors.New("service HTTP TLS verification or handshake failure")
	ErrInvalidResponse  = errors.New("service HTTP response is invalid or incomplete")
	ErrAmbiguousWrite   = errors.New("service HTTP write outcome is ambiguous")
	ErrRetryExhausted   = errors.New("service HTTP retry attempts exhausted")
	ErrAttemptTimeout   = errors.New("service HTTP attempt timed out")
	ErrTimeout          = errors.New("service HTTP operation timed out")
	ErrResponseTooLarge = errors.New("service HTTP response exceeds the configured limit")
)

type Event struct {
	Attempt  int
	Status   int
	Duration time.Duration
	Outcome  string
}

type Config struct {
	Origin            string
	TLS               tlsconfig.ClientConfig
	AllowLoopbackHTTP bool

	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	AttemptTimeout        time.Duration
	TotalTimeout          time.Duration

	MaxConnsPerHost  int
	MaxIdleConns     int
	MaxInFlight      int
	MaxResponseBytes int64
	Retry            RetryPolicy
	// Observe receives one safe event per application attempt. It is
	// synchronous and must not block; it never receives a URL or headers.
	Observe func(context.Context, Event)
}

func DefaultConfig(origin string) Config {
	return Config{
		Origin: origin, DialTimeout: 2 * time.Second, TLSHandshakeTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second, AttemptTimeout: 5 * time.Second,
		TotalTimeout: 8 * time.Second, MaxConnsPerHost: 16, MaxIdleConns: 8,
		MaxInFlight: 32, MaxResponseBytes: 1 << 20, Retry: RetryPolicy{MaxAttempts: 1},
	}
}

type Client struct {
	cfg       Config
	origin    origin
	transport *http.Transport
	lifetime  context.Context
	stop      context.CancelFunc
	inflight  chan struct{}
}

type origin struct {
	scheme    string
	authority string
	hostname  string
}

const (
	maxHeaderBytes = 64 << 10
	maxBodyBytes   = 1 << 30
	maxPoolSize    = 1 << 14
	maxOperation   = 10 * time.Minute
)

func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u == nil || u.Path != "" && u.Path != "/" || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(cfg.Origin, "#") {
		return nil, ErrOrigin
	}
	o, ok := canonicalOrigin(u)
	if !ok {
		return nil, ErrOrigin
	}
	if o.scheme == "http" {
		ip, err := netip.ParseAddr(o.hostname)
		if !cfg.AllowLoopbackHTTP || err != nil || !ip.Unmap().IsLoopback() {
			return nil, ErrOrigin
		}
		if cfg.TLS.CertFile != "" || cfg.TLS.KeyFile != "" || cfg.TLS.RootCAFile != "" ||
			cfg.TLS.ServerName != "" || cfg.TLS.MinVersion != 0 || cfg.TLS.HandshakeTimeout != 0 {
			return nil, ErrConfig // TLS configuration must not be used with plaintext.
		}
	}
	if cfg.Retry == (RetryPolicy{}) {
		cfg.Retry = RetryPolicy{MaxAttempts: 1}
	}
	if cfg.DialTimeout <= 0 || cfg.DialTimeout > time.Minute ||
		cfg.TLSHandshakeTimeout <= 0 || cfg.TLSHandshakeTimeout > time.Minute ||
		cfg.ResponseHeaderTimeout <= 0 || cfg.ResponseHeaderTimeout > maxOperation ||
		cfg.AttemptTimeout <= 0 || cfg.AttemptTimeout > maxOperation ||
		cfg.TotalTimeout <= 0 || cfg.TotalTimeout > maxOperation ||
		cfg.MaxConnsPerHost <= 0 || cfg.MaxConnsPerHost > maxPoolSize ||
		cfg.MaxIdleConns <= 0 || cfg.MaxIdleConns > maxPoolSize ||
		cfg.MaxInFlight <= 0 || cfg.MaxInFlight > maxPoolSize ||
		cfg.MaxResponseBytes <= 0 || cfg.MaxResponseBytes > maxBodyBytes || !cfg.Retry.valid() {
		return nil, ErrConfig
	}

	var transport *http.Transport
	if o.scheme == "https" {
		tlsCfg := cfg.TLS
		if tlsCfg.ServerName != "" {
			name, valid := canonicalHost(tlsCfg.ServerName)
			if !valid || name != o.hostname {
				return nil, ErrOrigin
			}
		}
		tlsCfg.ServerName = o.hostname
		if tlsCfg.HandshakeTimeout != 0 && tlsCfg.HandshakeTimeout != cfg.TLSHandshakeTimeout {
			return nil, ErrConfig
		}
		tlsCfg.HandshakeTimeout = cfg.TLSHandshakeTimeout
		transport, err = tlsconfig.Transport(tlsCfg)
		if err != nil {
			return nil, errors.Join(ErrConfig, err) // tlsconfig errors contain no input data.
		}
		transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
	} else {
		transport = &http.Transport{}
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols = protocols
	transport.ForceAttemptHTTP2 = false
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.DialContext = (&net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}).DialContext
	transport.ResponseHeaderTimeout = cfg.ResponseHeaderTimeout
	transport.MaxResponseHeaderBytes = maxHeaderBytes
	transport.MaxConnsPerHost = cfg.MaxConnsPerHost
	transport.MaxIdleConns = cfg.MaxIdleConns
	transport.MaxIdleConnsPerHost = min(cfg.MaxIdleConns, cfg.MaxConnsPerHost)
	transport.IdleConnTimeout = 60 * time.Second
	life, stop := context.WithCancel(context.Background())
	return &Client{
		cfg: cfg, origin: o, transport: transport,
		lifetime: life, stop: stop, inflight: make(chan struct{}, cfg.MaxInFlight),
	}, nil
}

func canonicalOrigin(u *url.URL) (origin, bool) {
	if u == nil || u.User != nil || u.Opaque != "" || u.Host == "" ||
		u.Fragment != "" || u.RawFragment != "" || u.Scheme != "https" && u.Scheme != "http" ||
		strings.HasSuffix(u.Host, ":") {
		return origin{}, false
	}
	host, ok := canonicalHost(u.Hostname())
	if !ok {
		return origin{}, false
	}
	port := u.Port()
	switch {
	case port == "" && u.Scheme == "https":
		port = "443"
	case port == "":
		port = "80"
	default:
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return origin{}, false
		}
		port = strconv.FormatUint(n, 10)
	}
	return origin{scheme: u.Scheme, authority: net.JoinHostPort(host, port), hostname: host}, true
}

func canonicalHost(host string) (string, bool) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), ip.Zone() == ""
	}
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return "", false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			b := label[i]
			if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
				return "", false
			}
		}
	}
	return strings.ToLower(host), true
}

// Close prevents future requests and cancels active operations, including
// response bodies. It is safe to call repeatedly.
func (c *Client) Close() {
	c.stop()
	c.transport.CloseIdleConnections()
}

// Do uses the configured retry policy only for GET, HEAD and OPTIONS with
// a replayable body. A successful response body must be closed by the caller.
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	return c.do(req, false)
}

// DoIdempotent explicitly attests a remote idempotency contract. Unsafe
// methods must carry one valid Idempotency-Key and a nonnil protocol body
// (the latter prevents opaque keyed replays in net/http). GetBody is needed
// for a subsequent application attempt. The remote service, not the client,
// owns the actual deduplication guarantee. Inspect HasAmbiguousWriteOutcome
// on a returned response before treating it as proof of an earlier outcome.
func (c *Client) DoIdempotent(req *http.Request) (*http.Response, error) {
	return c.do(req, true)
}

// HasAmbiguousWriteOutcome reports that an earlier attempt may have applied
// the write and was not conclusively answered. Inspect it before replacing
// res.Body; the caller must reconcile the outcome using the remote contract.
func HasAmbiguousWriteOutcome(res *http.Response) bool {
	if res == nil {
		return false
	}
	_, ok := res.Body.(*ambiguousResponseBody)
	return ok
}

type ambiguousResponseBody struct{ io.ReadCloser }

func (c *Client) do(req *http.Request, explicit bool) (_ *http.Response, resultErr error) {
	if req == nil {
		return nil, ErrInvalidRequest
	}
	sent := false
	defer func() {
		// The transport closes bodies it received, even on an error.
		if !sent && req.Body != nil {
			_ = req.Body.Close()
		}
	}()
	method, safe, _, err := c.validate(req, explicit)
	if err != nil {
		return nil, err
	}
	if err := c.operationError(req.Context()); err != nil {
		return nil, err
	}
	select {
	case c.inflight <- struct{}{}:
	default:
		return nil, ErrBusy
	}
	op, cancelOp := context.WithTimeout(req.Context(), c.cfg.TotalTimeout)
	var once sync.Once
	release := func() {
		once.Do(func() {
			cancelOp()
			<-c.inflight
		})
	}
	stopLife := context.AfterFunc(c.lifetime, cancelOp)
	stopOperation := context.AfterFunc(op, release)
	finish := func() {
		stopLife()
		stopOperation()
		release()
	}
	transferred := false
	defer func() {
		if !transferred {
			finish()
		}
	}()

	ambiguous := false
	defer func() {
		if ambiguous && resultErr != nil {
			resultErr = errors.Join(ErrAmbiguousWrite, resultErr)
		}
	}()
	bodyless := req.Body == nil || req.Body == http.NoBody
	tries := 1
	if (safe || explicit) && (bodyless || req.GetBody != nil) {
		tries = c.cfg.Retry.MaxAttempts
	}
	for attempt := 1; attempt <= tries; attempt++ {
		if err := c.operationError(op); err != nil {
			finish()
			return nil, err
		}
		attemptCtx, cancelAttempt := context.WithTimeout(op, c.cfg.AttemptTimeout)
		var tlsFailed, gotConn atomic.Bool
		outCtx := attemptCtx
		if !safe || c.origin.scheme == "https" {
			hooks := &httptrace.ClientTrace{}
			if !safe {
				// A connection handed to the HTTP/1 transport can carry
				// partial bytes even when WroteHeaders never fires.
				hooks.GotConn = func(httptrace.GotConnInfo) { gotConn.Store(true) }
			}
			if c.origin.scheme == "https" {
				hooks.TLSHandshakeDone = func(_ tls.ConnectionState, err error) { tlsFailed.Store(err != nil) }
			}
			outCtx = httptrace.WithClientTrace(attemptCtx, hooks)
		}
		out := req.Clone(outCtx)
		out.Method = method
		out.Host = ""      // derive Host from the already approved URL
		out.GetBody = nil  // only this layer may replay a request body
		out.Response = nil // never pass an inbound/previous response through
		if attempt > 1 && !bodyless {
			body, err := req.GetBody()
			if err != nil || body == nil || !safe && body == http.NoBody {
				if body != nil {
					_ = body.Close()
				}
				cancelAttempt()
				finish()
				return nil, ErrInvalidRequest
			}
			if err := c.operationError(op); err != nil {
				_ = body.Close()
				cancelAttempt()
				return nil, err
			}
			out.Body = body
		}

		started := time.Now()
		sent = true
		res, rawErr := c.transport.RoundTrip(out)
		if rawErr != nil {
			err := c.attemptError(op, attemptCtx, rawErr)
			if tlsFailed.Load() && errors.Is(err, ErrTransport) {
				err = ErrTLS
			}
			ambiguous = ambiguous || !safe && gotConn.Load()
			cancelAttempt()
			eligible := transient(rawErr, err)
			delay, canRetry := c.retryDelay(op, attempt, tries, "", eligible)
			if canRetry {
				c.observe(op, Event{attempt, 0, time.Since(started), "retry_transport"})
				if !wait(op, delay) {
					finish()
					return nil, c.operationError(op)
				}
				continue
			}
			class := outcome(err)
			if eligible && attempt == tries && tries > 1 {
				err = errors.Join(ErrRetryExhausted, err)
				class = "retry_exhausted"
			}
			c.observe(op, Event{attempt, 0, time.Since(started), outcomeWithAmbiguity(class, ambiguous)})
			finish()
			return nil, err
		}

		res.Request = nil // responses cannot expose request URLs or credentials.
		status := res.StatusCode
		if status < 200 || status > 599 {
			ambiguous = ambiguous || !safe
			cancelAttempt()
			_ = res.Body.Close()
			c.observe(op, Event{attempt, status, time.Since(started), outcomeWithAmbiguity("invalid_response", ambiguous)})
			return nil, ErrInvalidResponse
		}
		if redirect(status) {
			ambiguous = ambiguous || !safe
			cancelAttempt()
			_ = res.Body.Close()
			c.observe(op, Event{attempt, status, time.Since(started), outcomeWithAmbiguity("redirect_blocked", ambiguous)})
			finish()
			return nil, ErrRedirect
		}
		afterValues := res.Header.Values("Retry-After")
		var after string
		if len(afterValues) == 1 {
			after = afterValues[0]
		}
		delay, canRetry := c.retryDelay(op, attempt, tries, after, retryStatus(status) && len(afterValues) < 2)
		if canRetry {
			// An HTTP status selected for retry does not prove a write
			// was not applied. Only the receiver's contract can do so.
			ambiguous = ambiguous || !safe
			cancelAttempt()
			_ = res.Body.Close()
			c.observe(op, Event{attempt, status, time.Since(started), "retry_status"})
			if !wait(op, delay) {
				finish()
				return nil, c.operationError(op)
			}
			continue
		}
		if method != http.MethodHead && res.Body != http.NoBody && res.ContentLength > c.cfg.MaxResponseBytes {
			ambiguous = ambiguous || !safe
			cancelAttempt()
			_ = res.Body.Close()
			c.observe(op, Event{attempt, status, time.Since(started), outcomeWithAmbiguity("response_limit", ambiguous)})
			finish()
			return nil, ErrResponseTooLarge
		}
		class := "response"
		if retryStatus(status) && attempt == tries && tries > 1 {
			class = "retry_exhausted"
		}
		c.observe(op, Event{attempt, status, time.Since(started), outcomeWithAmbiguity(class, ambiguous)})
		if res.Body == http.NoBody {
			if ambiguous {
				res.Body = &ambiguousResponseBody{res.Body}
			}
			cancelAttempt()
			finish()
			return res, nil
		}
		body := &boundedBody{
			source: res.Body, remaining: c.cfg.MaxResponseBytes,
			finish: func() { cancelAttempt(); finish() },
			safeError: func(raw error) error {
				err := raw
				if !errors.Is(raw, ErrResponseTooLarge) {
					// Automatic body cleanup cancels op. An attempt
					// deadline must not be mistaken for that cancellation.
					if attemptCtx.Err() == context.DeadlineExceeded &&
						op.Err() == context.Canceled && req.Context().Err() == nil && c.lifetime.Err() == nil {
						err = errors.Join(ErrAttemptTimeout, context.DeadlineExceeded)
					} else {
						err = c.attemptError(op, attemptCtx, raw)
					}
				}
				if !safe {
					err = errors.Join(ErrAmbiguousWrite, err)
				}
				return err
			},
		}
		context.AfterFunc(attemptCtx, func() { _ = body.Close() })
		res.Body = body
		if ambiguous {
			res.Body = &ambiguousResponseBody{body}
		}
		transferred = true
		return res, nil
	}
	panic("service HTTP exhausted an invalid retry plan")
}

func (c *Client) validate(req *http.Request, explicit bool) (method string, safe bool, key string, err error) {
	o, ok := canonicalOrigin(req.URL)
	if !ok || o != c.origin {
		return "", false, "", ErrOrigin
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		return "", false, "", ErrOrigin
	}
	if req.RequestURI != "" || len(req.Trailer) != 0 || len(req.TransferEncoding) != 0 {
		return "", false, "", ErrInvalidRequest
	}
	method = req.Method
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		safe = true
	case http.MethodTrace, http.MethodConnect:
		return "", false, "", ErrInvalidRequest
	}
	var seen bool
	for name, values := range req.Header {
		switch strings.ToLower(name) {
		case "host", "upgrade", "connection", "proxy-authorization", "proxy-connection", "transfer-encoding", "trailer",
			"forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-client-cert", "x-real-ip":
			return "", false, "", ErrInvalidRequest
		case "x-idempotency-key":
			// Go treats this legacy alias as a native replay signal too.
			// Disallow it so the service contract has exactly one spelling.
			return "", false, "", ErrIdempotency
		case "idempotency-key":
			if seen || len(values) != 1 || !validKey(values[0]) {
				return "", false, "", ErrIdempotency
			}
			key, seen = values[0], true
		}
	}
	if !safe && (explicit != seen || explicit && (req.Body == nil || req.Body == http.NoBody || req.GetBody == nil)) {
		return "", false, "", ErrIdempotency
	}
	return method, safe, key, nil
}

func validKey(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			b == '-' || b == '_' || b == '.' || b == ':') {
			return false
		}
	}
	return true
}

func (c *Client) observe(ctx context.Context, event Event) {
	if c.cfg.Observe != nil {
		c.cfg.Observe(ctx, event)
	}
}

func (c *Client) operationError(op context.Context) error {
	if c.lifetime.Err() != nil {
		return ErrClosed
	}
	switch op.Err() {
	case context.Canceled:
		return context.Canceled
	case context.DeadlineExceeded:
		return errors.Join(ErrTimeout, context.DeadlineExceeded)
	default:
		return nil
	}
}

func (c *Client) attemptError(op, attempt context.Context, raw error) error {
	if err := c.operationError(op); err != nil {
		return err
	}
	var timeout net.Error
	if errors.Is(attempt.Err(), context.DeadlineExceeded) || errors.Is(raw, context.DeadlineExceeded) ||
		errors.As(raw, &timeout) && timeout.Timeout() {
		return errors.Join(ErrAttemptTimeout, context.DeadlineExceeded)
	}
	if errors.Is(raw, context.Canceled) {
		return context.Canceled
	}
	var verify *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var remote *net.OpError
	var protocol *http.ProtocolError
	var textProtocol textproto.ProtocolError
	// TLS 1.3 peer alerts (e.g. missing mTLS credentials) can arrive
	// after a successful local handshake. crypto/tls reports them as
	// a remote error rather than a usable application response.
	if errors.As(raw, &verify) || errors.As(raw, &record) ||
		c.origin.scheme == "https" && errors.As(raw, &remote) && remote.Op == "remote error" {
		return ErrTLS
	}
	if errors.As(raw, &protocol) || errors.As(raw, &textProtocol) || errors.Is(raw, io.ErrUnexpectedEOF) {
		return ErrInvalidResponse
	}
	return ErrTransport
}

func transient(raw, classified error) bool {
	if errors.Is(classified, ErrAttemptTimeout) {
		return true
	}
	if errors.Is(classified, ErrTransport) || errors.Is(classified, ErrInvalidResponse) {
		return errors.Is(raw, io.EOF) || errors.Is(raw, io.ErrUnexpectedEOF) ||
			errors.Is(raw, syscall.ECONNRESET) || errors.Is(raw, syscall.ECONNREFUSED) ||
			errors.Is(raw, syscall.EPIPE)
	}
	return false
}

func (c *Client) retryDelay(ctx context.Context, attempt, tries int, retryAfter string, eligible bool) (time.Duration, bool) {
	if !eligible || attempt >= tries || c.operationError(ctx) != nil {
		return 0, false
	}
	now := time.Now()
	delay, ok := c.cfg.Retry.delay(attempt, retryAfter, now)
	deadline, _ := ctx.Deadline()
	return delay, ok && delay < deadline.Sub(now)
}

func wait(ctx context.Context, delay time.Duration) bool {
	if delay == 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func redirect(s int) bool {
	switch s {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func outcomeWithAmbiguity(class string, ambiguous bool) string {
	if ambiguous {
		return "ambiguous_write"
	}
	return class
}

func outcome(err error) string {
	switch {
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrTLS):
		return "tls_error"
	case errors.Is(err, ErrInvalidResponse):
		return "invalid_response"
	default:
		return "transport_error"
	}
}

type boundedBody struct {
	source    io.ReadCloser
	remaining int64
	finish    func()
	safeError func(error) error
	once      sync.Once
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining+1]
	}
	n, err := b.source.Read(p)
	if int64(n) > b.remaining {
		n = int(b.remaining)
		b.remaining = 0
		_ = b.Close()
		return n, b.safeError(ErrResponseTooLarge)
	}
	b.remaining -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		err = b.safeError(err)
	}
	if err != nil {
		_ = b.Close()
	}
	return n, err
}

func (b *boundedBody) Close() error {
	var err error
	b.once.Do(func() {
		defer b.finish()
		if b.source.Close() != nil {
			err = ErrTransport
		}
	})
	return err
}
