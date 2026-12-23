package baox

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

const maxTTLSeconds = int64((1<<63 - 1) / int64(time.Second))

// Client is a concurrency-safe OpenBao client for KV v2 reads and opt-in
// database credential leases. Its AppRole and token state is private.
type Client struct {
	sdk       *bao.Client
	transport *http.Transport
	mount     string
	timeout   time.Duration
	life      context.Context
	cancel    context.CancelFunc

	mu         sync.Mutex
	session    session
	pending    *renewal
	renewalErr error
	closed     bool
}

type session struct {
	expires, renewAt time.Time
	renewable        bool
}

type renewal struct {
	done chan struct{}
	err  error // published before done closes
}

// New performs one bounded AppRole login. No environment login, agent,
// fallback, token lookup or second login is attempted.
func New(ctx context.Context, cfg Config, credentials Credentials) (*Client, error) {
	origin, err := validate(cfg)
	if err != nil {
		return nil, err
	}
	if !validCredential(credentials.RoleID) || !validCredential(credentials.SecretID) {
		return nil, ErrConfig
	}
	sdk, transport, err := wireClient(cfg, origin)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	secret, err := sdk.Logical().WriteWithContext(ctx, "auth/"+cfg.AuthMount+"/login",
		map[string]any{"role_id": credentials.RoleID, "secret_id": credentials.SecretID})
	if err != nil {
		transport.CloseIdleConnections()
		return nil, classify(ctx, err, true)
	}
	if secret == nil || secret.Auth == nil || !validCredential(secret.Auth.ClientToken) {
		transport.CloseIdleConnections()
		return nil, ErrAuthentication
	}
	initial, err := parseSession(secret.Auth, start)
	if err != nil {
		transport.CloseIdleConnections()
		return nil, err
	}
	sdk.SetToken(secret.Auth.ClientToken)
	life, stop := context.WithCancel(context.Background())
	return &Client{sdk: sdk, transport: transport, mount: cfg.Mount, timeout: cfg.Timeout,
		life: life, cancel: stop, session: initial}, nil
}

func validCredential(value string) bool {
	if len(value) == 0 || len(value) > 8192 {
		return false
	}
	for i := range len(value) {
		if value[i] <= ' ' || value[i] >= 127 {
			return false
		}
	}
	return true
}

func parseSession(auth *bao.SecretAuth, start time.Time) (session, error) {
	if auth == nil || auth.LeaseDuration <= 0 || int64(auth.LeaseDuration) > maxTTLSeconds {
		return session{}, ErrAuthentication
	}
	ttl := time.Duration(auth.LeaseDuration) * time.Second
	expires := start.Add(ttl)
	if !time.Now().Before(expires) {
		return session{}, ErrExpired
	}
	return session{expires: expires, renewAt: expires.Add(-ttl / 3), renewable: auth.Renewable}, nil
}

// Read returns the requested KV v2 secret values. Paths are relative to Mount
// and never included in errors. No cache, fallback or KV mutation exists.
func (c *Client) Read(ctx context.Context, path string) (map[string]any, error) {
	if !validPath(path) {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	stop := context.AfterFunc(c.life, cancel)
	defer cancel()
	defer stop()
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	secret, err := c.sdk.KVv2(c.mount).Get(ctx, path)
	if c.life.Err() != nil {
		return nil, ErrClosed
	}
	if err != nil {
		return nil, classify(ctx, err, false)
	}
	if secret == nil || secret.Data == nil {
		return nil, ErrNotFound
	}
	return secret.Data, nil
}

func (c *Client) ready(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return classify(ctx, err, false)
	}
	if current := c.pending; current != nil {
		c.mu.Unlock()
		return c.waitRenewal(ctx, current)
	}
	now := time.Now()
	if err := c.sessionErrorLocked(now); err != nil {
		c.mu.Unlock()
		return err
	}
	if !c.session.renewable || now.Before(c.session.renewAt) {
		c.mu.Unlock()
		return nil
	}
	current := &renewal{done: make(chan struct{})}
	c.pending = current
	go c.renew(current, c.session.expires)
	c.mu.Unlock()
	return c.waitRenewal(ctx, current)
}

func (c *Client) sessionErrorLocked(now time.Time) error {
	switch {
	case c.closed:
		return ErrClosed
	case !now.Before(c.session.expires):
		return ErrExpired
	default:
		return c.renewalErr
	}
}

func (c *Client) waitRenewal(ctx context.Context, current *renewal) error {
	select {
	case <-current.done:
	case <-ctx.Done():
	case <-c.life.Done():
	}
	// A reader owns only its wait, including the reader that started the
	// flight. Close takes precedence even when the result is also ready.
	if c.life.Err() != nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return classify(ctx, err, false)
	}
	if current.err != nil {
		return current.err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionErrorLocked(time.Now())
}

func (c *Client) renew(current *renewal, previousExpiry time.Time) {
	// Create an independent operation budget, bounded by the client lifecycle.
	ctx, cancel := context.WithTimeout(c.life, c.timeout)
	started := time.Now()
	var renewed session
	var err error
	if !started.Before(previousExpiry) {
		err = ErrExpired
	} else {
		secret, requestErr := c.sdk.Auth().Token().RenewSelfWithContext(ctx, 0)
		switch {
		case ctx.Err() != nil:
			err = classify(ctx, ctx.Err(), true)
		case requestErr != nil:
			err = classify(ctx, requestErr, true)
		case secret == nil || secret.Auth == nil ||
			(secret.Auth.ClientToken != "" && secret.Auth.ClientToken != c.sdk.Token()):
			err = ErrAuthentication
		default:
			renewed, err = parseSession(secret.Auth, started)
		}
	}
	cancel()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		err = ErrClosed
	} else if err != nil {
		// A failed or ambiguous shared operation is terminal, without fallback.
		c.renewalErr = err
		c.sdk.ClearToken()
	} else {
		c.session = renewed
	}
	current.err = err
	c.pending = nil
	close(current.done)
}

// Close cancels active work, joins any shared renewal, and releases idle
// resources. It invalidates the local session but does not revoke remotely.
func (c *Client) Close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.cancel()
		c.sdk.ClearToken()
	}
	current := c.pending
	c.mu.Unlock()
	if current != nil {
		<-current.done
	}
	c.transport.CloseIdleConnections()
}

func classify(ctx context.Context, err error, authentication bool) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return context.Canceled
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return errors.Join(ErrUnavailable, context.DeadlineExceeded)
	}
	if !authentication && errors.Is(err, bao.ErrSecretNotFound) {
		return ErrNotFound
	}
	var response *bao.ResponseError
	if errors.As(err, &response) {
		switch response.StatusCode {
		case http.StatusBadRequest, http.StatusNotFound:
			if authentication {
				return ErrAuthentication
			}
			if response.StatusCode == http.StatusNotFound {
				return ErrNotFound
			}
		case http.StatusUnauthorized:
			return ErrAuthentication
		case http.StatusForbidden:
			if authentication {
				return ErrAuthentication
			}
			return ErrPermission
		}
	}
	return ErrUnavailable
}
