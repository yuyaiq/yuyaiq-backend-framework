// Package eventnats binds a single authorized workload to one JetStream
// subject. Stream and durable provisioning belong to deployment operators.
package eventnats

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"regexp"

	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

const MaxMessage = 72 * 1024

var (
	ErrConfig      = errors.New("invalid event broker configuration")
	ErrClosed      = errors.New("event broker closed")
	ErrBusy        = errors.New("event broker capacity exhausted")
	ErrUnavailable = errors.New("event broker unavailable")
	ErrAmbiguous   = errors.New("event broker confirmation unknown")
	ErrRejected    = errors.New("event broker rejected operation")
	ErrNoMessage   = errors.New("no event available")
	name           = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
	subject        = regexp.MustCompile(`^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+){1,7}$`)
)

type Config struct {
	URL, Stream, Subject string
	// Consumer is empty on publishers, and the preprovisioned durable on consumers.
	Consumer string
	// Separate per-workload credentials; never put credentials in URL.
	Username, Password string
	// InboxPrefix separates replies from other workload principals.
	InboxPrefix string
	TLS         *tls.Config
	// Lab-only. Disabled by default. Restricted to explicit loopback IP and
	// prevents use of credentials on an unencrypted connection.
	AllowPlaintextLoopback                        bool
	DialTimeout, OperationTimeout, ReconnectDelay time.Duration
}

type Client struct {
	cfg        Config
	life       context.Context
	cancel     context.CancelFunc
	slots      chan struct{}
	mu         sync.Mutex
	conn       *nats.Conn
	connecting sync.WaitGroup
	nextDial   time.Time
	closed     bool
	once       sync.Once
}

func New(c Config) (*Client, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u == nil || u.User != nil || u.Port() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" ||
		len(c.Subject) > 128 || !subject.MatchString(c.Subject) || !name.MatchString(c.Stream) || c.Consumer != "" && !name.MatchString(c.Consumer) ||
		!duration(c.DialTimeout) || !duration(c.OperationTimeout) || !duration(c.ReconnectDelay) || c.InboxPrefix != "" && !subject.MatchString(c.InboxPrefix) {
		return nil, ErrConfig
	}
	if c.TLS == nil {
		ip := net.ParseIP(u.Hostname())
		if !c.AllowPlaintextLoopback || u.Scheme != "nats" || ip == nil || !ip.IsLoopback() || c.Username != "" || c.Password != "" {
			return nil, ErrConfig
		}
	} else {
		if u.Scheme != "tls" || c.TLS.InsecureSkipVerify || c.TLS.MinVersion < tls.VersionTLS12 || c.Username == "" || c.Password == "" || c.InboxPrefix == "" {
			return nil, ErrConfig
		}
		c.TLS = c.TLS.Clone()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{cfg: c, life: ctx, cancel: cancel, slots: make(chan struct{}, 1)}, nil
}
func duration(d time.Duration) bool { return d >= time.Millisecond && d <= time.Minute }

func (c *Client) start(ctx context.Context) (context.Context, func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, nil, ErrClosed
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	select {
	case c.slots <- struct{}{}:
	default:
		return nil, nil, ErrBusy
	}
	op, cancel := context.WithTimeout(ctx, c.cfg.OperationTimeout)
	stop := context.AfterFunc(c.life, cancel)
	if c.life.Err() != nil {
		cancel()
	}
	return op, func() { stop(); cancel(); <-c.slots }, nil
}

type dialer struct {
	ctx     context.Context
	timeout time.Duration
}

func (d dialer) Dial(network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: d.timeout, KeepAlive: 30 * time.Second}).DialContext(d.ctx, network, address)
}

func (c *Client) connection(ctx context.Context) (*nats.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if ctx.Err() != nil {
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	if nc := c.conn; nc != nil && nc.IsConnected() {
		c.mu.Unlock()
		return nc, nil
	}
	c.conn = nil
	if time.Now().Before(c.nextDial) {
		c.mu.Unlock()
		return nil, ErrUnavailable
	}
	c.connecting.Add(1)
	c.mu.Unlock()
	defer c.connecting.Done()
	d := c.cfg.DialTimeout
	if deadline, ok := ctx.Deadline(); ok {
		d = min(d, time.Until(deadline))
	}
	if d <= 0 {
		return nil, context.DeadlineExceeded
	}
	opts := []nats.Option{nats.NoReconnect(), nats.ReconnectBufSize(-1), nats.Timeout(d), nats.SetCustomDialer(dialer{ctx, d}),
		nats.PingInterval(5 * time.Second), nats.MaxPingsOutstanding(2), nats.IgnoreDiscoveredServers(),
		nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) { /* never emit raw subjects/credentials */ })}
	if c.cfg.TLS != nil {
		opts = append(opts, nats.Secure(c.cfg.TLS), nats.UserInfo(c.cfg.Username, c.cfg.Password), nats.CustomInboxPrefix(c.cfg.InboxPrefix))
	}
	nc, err := nats.Connect(c.cfg.URL, opts...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || ctx.Err() != nil || c.closed {
		if nc != nil {
			nc.Close()
		}
		c.nextDial = time.Now().Add(c.cfg.ReconnectDelay)
		if c.closed {
			return nil, ErrClosed
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, nats.ErrAuthorization) {
			return nil, ErrRejected
		}
		return nil, ErrUnavailable
	}
	c.conn = nc
	return nc, nil
}

func (c *Client) discard(nc *nats.Conn) {
	c.mu.Lock()
	if c.conn == nc {
		c.conn = nil
		c.nextDial = time.Now().Add(c.cfg.ReconnectDelay)
	}
	c.mu.Unlock()
	nc.Close()
}

// Close stops admission, closes the physical connection (not drain), and
// waits only for a bounded startup dial. Go callbacks must honor context.
func (c *Client) Close() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.cancel()
		nc := c.conn
		c.conn = nil
		c.mu.Unlock()
		if nc != nil {
			nc.Close()
		}
		c.connecting.Wait()
	})
}

// Publish waits for the broker's synchronous acknowledgement. Its durability
// is determined by the preprovisioned stream and file-store configuration.
func (c *Client) Publish(ctx context.Context, wire []byte) error {
	if c.cfg.Consumer != "" || len(wire) == 0 || len(wire) > MaxMessage {
		return ErrRejected
	}
	op, done, err := c.start(ctx)
	if err != nil {
		return err
	}
	defer done()
	nc, err := c.connection(op)
	if err != nil {
		return err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return ErrUnavailable
	}
	if op.Err() != nil {
		return op.Err()
	}
	m := nats.NewMsg(c.cfg.Subject)
	m.Data = wire
	m.Header.Set("Content-Type", "application/cloudevents+json")
	ack, err := js.PublishMsg(op, m, jetstream.WithExpectStream(c.cfg.Stream), jetstream.WithRetryAttempts(0))
	if err == nil && ack != nil && ack.Stream == c.cfg.Stream && ack.Sequence > 0 {
		return nil
	}
	if errors.Is(err, nats.ErrMaxPayload) {
		return ErrRejected
	}
	if errors.Is(err, jetstream.ErrNoStreamResponse) {
		return ErrUnavailable
	}
	// There may be no remaining client-side waiter, but the server may yet
	// commit the request. Never treat it as a definitive negative outcome.
	c.discard(nc)
	if c.life.Err() != nil {
		return errors.Join(ErrAmbiguous, ErrClosed)
	}
	return errors.Join(ErrAmbiguous, op.Err())
}

type Delivery struct {
	Wire []byte
	// Reference is a stable message identity, not an authentication claim.
	Reference string
	Attempt   uint64
}
type Disposition struct {
	Ack bool
	// A positive delay requests broker redelivery; use a bounded policy.
	RetryAfter time.Duration
}

// Handle pulls exactly one message without a background prefetch. Ack only
// when fn reports its local transaction/parking record committed. An unknown
// ACK never invokes the callback a second time locally.
func (c *Client) Handle(ctx context.Context, fn func(context.Context, Delivery) Disposition) error {
	if c.cfg.Consumer == "" || fn == nil {
		return ErrConfig
	}
	op, done, err := c.start(ctx)
	if err != nil {
		return err
	}
	defer done()
	nc, err := c.connection(op)
	if err != nil {
		return err
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return ErrUnavailable
	}
	sub, err := js.Consumer(op, c.cfg.Stream, c.cfg.Consumer)
	if err != nil {
		if op.Err() != nil {
			c.discard(nc)
			return c.interrupted(op)
		}
		return ErrUnavailable
	}
	m, err := sub.Next(jetstream.FetchContext(op))
	if err != nil {
		if errors.Is(err, jetstream.ErrNoMessages) {
			return ErrNoMessage
		}
		if op.Err() != nil {
			c.discard(nc)
			return c.interrupted(op)
		}
		return ErrUnavailable
	}
	meta, err := m.Metadata()
	if err != nil || meta.Stream != c.cfg.Stream || m.Subject() != c.cfg.Subject || meta.Sequence.Stream == 0 || meta.Timestamp.IsZero() {
		return ErrRejected
	}
	if op.Err() != nil {
		return c.interrupted(op)
	}
	wire := m.Data()
	if len(wire) > MaxMessage {
		wire = nil
	} // classify as invalid envelope, never pass a large value
	d := fn(op, Delivery{Wire: wire, Reference: brokerReference(meta.Stream, meta.Sequence.Stream, meta.Timestamp, m.Data()), Attempt: meta.NumDelivered})
	if op.Err() != nil {
		return c.interrupted(op)
	}
	if d.Ack {
		if err := m.DoubleAck(op); err != nil {
			c.discard(nc)
			return errors.Join(ErrAmbiguous, c.interrupted(op))
		}
		return nil
	}
	if d.RetryAfter < time.Millisecond || d.RetryAfter > time.Hour {
		return ErrConfig
	}
	if err := m.NakWithDelay(d.RetryAfter); err != nil {
		return ErrUnavailable
	}
	// Flush verifies the connection accepted the write, not a durable NAK.
	if err := nc.FlushWithContext(op); err != nil {
		c.discard(nc)
		return errors.Join(ErrAmbiguous, c.interrupted(op))
	}
	return nil
}

func (c *Client) interrupted(ctx context.Context) error {
	if c.life.Err() != nil {
		return ErrClosed
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrUnavailable
}
