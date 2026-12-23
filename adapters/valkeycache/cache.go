// Package valkeycache implements optional cache-aside for authorized,
// revisioned data. Valkey is never the authority for access or revisions.
package valkeycache

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/valkey-io/valkey-go"
)

var (
	ErrConfig         = errors.New("invalid cache configuration")
	ErrScope          = errors.New("invalid cache scope")
	ErrUnavailable    = errors.New("cache unavailable")
	ErrClosed         = errors.New("cache is closed")
	ErrSourceBusy     = errors.New("cache source capacity exhausted")
	ErrInvalidContent = errors.New("invalid source representation")
)

type Config struct {
	// Address is a single Valkey endpoint, not a URL.
	Address string
	// Namespace separates services and incompatible cache schemas, e.g. catalog-v1.
	Namespace              string
	Username, Password     string
	TLS                    *tls.Config
	AllowLoopbackPlaintext bool
	TTL, Timeout           time.Duration
	MaxValueBytes          int
	MaxInFlight            int
	// SourceTimeout bounds the payload loader, not the application's
	// authorization callback. The caller must bound that separately.
	SourceTimeout time.Duration
	// MaxSourceInFlight limits payload loads, including fallback; no queue.
	MaxSourceInFlight int
	// Observe receives a bounded outcome, never keys, payloads or backend errors.
	// It may be called concurrently and must not block.
	Observe      func(Outcome)
	ObserveEvent func(Event)
}

type Outcome uint8

const (
	Hit Outcome = iota + 1
	Miss
	Bypass
	FillSkipped
	Invalidated
	InvalidationFailed
	InfrastructureFailure
	CacheSaturated
	Fallback
	SourceLoad
	SourceSaturated
	Corrupted
	AuthoritativeBypass
)

// Event is safe to bridge into structured logs or metrics.
type Event struct {
	Outcome  Outcome
	Duration time.Duration
}

func (o Outcome) String() string {
	switch o {
	case Hit:
		return "hit"
	case Miss:
		return "miss"
	case Bypass:
		return "bypass"
	case FillSkipped:
		return "fill_skipped"
	case Invalidated:
		return "invalidated"
	case InvalidationFailed:
		return "invalidation_failed"
	case InfrastructureFailure:
		return "infrastructure_failure"
	case CacheSaturated:
		return "cache_saturated"
	case Fallback:
		return "fallback"
	case SourceLoad:
		return "source_load"
	case SourceSaturated:
		return "source_saturated"
	case Corrupted:
		return "corrupted"
	case AuthoritativeBypass:
		return "authoritative_bypass"
	default:
		return "unknown"
	}
}

// Scope must come from verified authorization and the authoritative database.
// Revision is an opaque value never reused for a changed or recreated object.
type Scope struct{ Tenant, Resource, Revision string }

type Cache struct {
	client                valkey.Client
	namespace, ttl, limit string
	timeout               time.Duration
	maxValue              int
	observe               func(Outcome)
	inFlight              chan struct{}
	close                 sync.Once
	life                  context.Context
	stop                  context.CancelFunc
	sourceInFlight        chan struct{}
	sourceTimeout         time.Duration
	observeEvent          func(Event)
	workerMu              sync.Mutex
	workers               sync.WaitGroup
}

func Open(cfg Config) (*Cache, error) {
	if cfg.SourceTimeout == 0 {
		cfg.SourceTimeout = 2 * time.Second
	}
	if cfg.MaxSourceInFlight == 0 {
		cfg.MaxSourceInFlight = cfg.MaxInFlight
	}
	host, port, err := net.SplitHostPort(cfg.Address)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || n == 0 || len(host) > 253 ||
		!validNamespace(cfg.Namespace) || cfg.TTL < time.Millisecond || cfg.TTL > 24*time.Hour ||
		cfg.Timeout < time.Millisecond || cfg.Timeout > 5*time.Second ||
		cfg.SourceTimeout < time.Millisecond || cfg.SourceTimeout > 30*time.Second ||
		cfg.MaxSourceInFlight < 1 || cfg.MaxSourceInFlight > 4096 ||
		cfg.MaxValueBytes < 1 || cfg.MaxValueBytes > 4<<20 || cfg.MaxInFlight < 1 || cfg.MaxInFlight > 4096 {
		return nil, ErrConfig
	}
	var copyTLS *tls.Config
	if cfg.TLS != nil {
		copyTLS = cfg.TLS.Clone()
		if copyTLS.InsecureSkipVerify || copyTLS.MinVersion != 0 && copyTLS.MinVersion < tls.VersionTLS12 ||
			copyTLS.MaxVersion != 0 && copyTLS.MaxVersion < tls.VersionTLS12 ||
			copyTLS.ServerName != "" && !strings.EqualFold(copyTLS.ServerName, host) {
			return nil, ErrConfig
		}
		copyTLS.ServerName = host
		if copyTLS.MinVersion == 0 {
			copyTLS.MinVersion = tls.VersionTLS13
		}
		if copyTLS.MaxVersion != 0 && copyTLS.MaxVersion < copyTLS.MinVersion {
			return nil, ErrConfig
		}
	} else {
		ip, err := netip.ParseAddr(host)
		if !cfg.AllowLoopbackPlaintext || err != nil || !ip.Unmap().IsLoopback() ||
			cfg.Username != "" || cfg.Password != "" {
			return nil, ErrConfig
		}
	}
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{cfg.Address}, Username: cfg.Username, Password: cfg.Password, TLSConfig: copyTLS,
		Dialer: net.Dialer{Timeout: cfg.Timeout, KeepAlive: 30 * time.Second}, ConnWriteTimeout: cfg.Timeout,
		ForceSingleClient: true, DisableCache: true, DisableRetry: true, PipelineMultiplex: -1,
		// Lua commands use the SDK's synchronous pool. A slot cannot be
		// recycled until its reply arrives or its socket has been discarded.
		// The SDK still uses a separate wire to validate initial connectivity.
		DisableAutoPipelining: true, BlockingPoolSize: cfg.MaxInFlight,
		BlockingPoolCleanup: time.Minute,
		RingScaleEachConn:   3, ReadBufferEachConn: 32 << 10, WriteBufferEachConn: 32 << 10,
	})
	if err != nil {
		if client != nil {
			client.Close()
		}
		return nil, ErrUnavailable
	}
	life, stop := context.WithCancel(context.Background())
	return &Cache{client: client, namespace: cfg.Namespace, ttl: strconv.FormatInt(cfg.TTL.Milliseconds(), 10),
		limit: strconv.Itoa(cfg.MaxValueBytes), timeout: cfg.Timeout, maxValue: cfg.MaxValueBytes,
		observe: cfg.Observe, inFlight: make(chan struct{}, cfg.MaxInFlight),
		observeEvent: cfg.ObserveEvent, life: life, stop: stop,
		sourceTimeout: cfg.SourceTimeout, sourceInFlight: make(chan struct{}, cfg.MaxSourceInFlight)}, nil
}

// Close rejects new calls, cancels active calls and closes the transport.
// Authorization and loader callbacks must honor their context.
func (c *Cache) Close() {
	c.close.Do(func() {
		c.workerMu.Lock()
		c.stop()
		c.workerMu.Unlock()
		c.client.Close()
		c.workers.Wait()
	})
}

// Socket deadlines and context timers are scheduled independently. Never start
// fallback (or return a hit) after the deadline just because the timer's
// cancellation callback has not run yet.
func budgetError(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (c *Cache) callContext(parent context.Context) (context.Context, func(), error) {
	if c.life != nil && c.life.Err() != nil {
		return nil, nil, ErrClosed
	}
	if err := budgetError(parent); err != nil {
		return nil, nil, err
	}
	if c.life == nil {
		return parent, func() {}, nil
	}
	ctx, cancel := context.WithCancelCause(parent)
	stop := context.AfterFunc(c.life, func() { cancel(ErrClosed) })
	if c.life.Err() != nil {
		cancel(ErrClosed)
	}
	return ctx, func() { stop(); cancel(nil) }, nil
}

func validNamespace(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := range len(s) {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

func (c *Cache) key(s Scope) (string, error) {
	h := sha256.New()
	for _, v := range [...]string{s.Tenant, s.Resource, s.Revision} {
		if len(v) == 0 || len(v) > 512 {
			return "", ErrScope
		}
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(v)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(v))
	}
	return "ybf:cache:" + c.namespace + ":" + hex.EncodeToString(h.Sum(nil)), nil
}

// Let the first source fill win for a revision. A new reservation always has
// a different fence. Expiration, eviction and DEL therefore cannot cause ABA.
var lookup = valkey.NewLuaScript(`
if redis.call('HSTRLEN', KEYS[1], 'f') > 64 then return {} end
local fence = redis.call('HGET', KEYS[1], 'f')
if fence == '!' then return {} end
if not fence then
  redis.call('HSET', KEYS[1], 'f', ARGV[1])
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
  return {ARGV[1]}
end
if redis.call('HSTRLEN', KEYS[1], 'v') > tonumber(ARGV[3]) then return {} end
local value = redis.call('HGET', KEYS[1], 'v')
if value ~= false then return {fence, value} end
return {fence}
`)

var fill = valkey.NewLuaScript(`
if redis.call('HGET', KEYS[1], 'f') ~= ARGV[1] then return 0 end
if redis.call('HEXISTS', KEYS[1], 'v') ~= 0 then return 0 end
redis.call('HSET', KEYS[1], 'v', ARGV[2])
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1
`)

// A short tombstone also fences a previously authorized reader that had
// not reserved an entry when the invalidation reached Valkey.
var invalidate = valkey.NewLuaScript(`
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'f', '!')
redis.call('PEXPIRE', KEYS[1], ARGV[1])
return 1
`)

// evictCorrupt compares both the fence and value; never deletes a different
// representation or a tombstone installed by a concurrent writer.
var evictCorrupt = valkey.NewLuaScript(`
if redis.call('HGET', KEYS[1], 'f') ~= ARGV[1] then return 0 end
if redis.call('HGET', KEYS[1], 'v') ~= ARGV[2] then return 0 end
redis.call('DEL', KEYS[1])
return 1
`)

// Load authorizes first and caches only successful exact-revision loads.
func (c *Cache) Load(ctx context.Context, authorize func(context.Context) (Scope, error), source func(context.Context, Scope) ([]byte, error)) ([]byte, error) {
	return c.load(ctx, authorize, source, nil, false)
}

// LoadChecked validates both cached and source representations. The validator
// is a pure function and must not mutate, retain or log the supplied bytes.
// An invalid cache hit falls back; invalid source data is rejected and not cached.
func (c *Cache) LoadChecked(ctx context.Context, authorize func(context.Context) (Scope, error), source func(context.Context, Scope) ([]byte, error), valid func([]byte) bool) ([]byte, error) {
	if valid == nil {
		return nil, ErrConfig
	}
	return c.load(ctx, authorize, source, valid, false)
}

// LoadAuthoritative bypasses Valkey while retaining authorization and source
// admission. The caller chooses its primary/database consistency contract.
func (c *Cache) LoadAuthoritative(ctx context.Context, authorize func(context.Context) (Scope, error), source func(context.Context, Scope) ([]byte, error)) ([]byte, error) {
	return c.load(ctx, authorize, source, nil, true)
}

func (c *Cache) load(parent context.Context, authorize func(context.Context) (Scope, error), source func(context.Context, Scope) ([]byte, error), valid func([]byte) bool, direct bool) ([]byte, error) {
	ctx, finish, err := c.callContext(parent)
	if err != nil {
		return nil, err
	}
	defer finish()
	if authorize == nil || source == nil {
		return nil, ErrConfig
	}
	if err = budgetError(ctx); err != nil {
		return nil, err
	}
	scope, err := authorize(ctx)
	if cause := budgetError(ctx); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, err
	}
	key, err := c.key(scope)
	if err != nil {
		return nil, err
	}
	if direct {
		c.record(AuthoritativeBypass, 0)
		return c.loadPrimary(ctx, scope, source, valid)
	}
	start := time.Now()
	fence := ""
	response, cacheErr, admitted := runCacheOp(c, ctx, func(op context.Context) ([]valkey.ValkeyMessage, error) {
		return lookup.Exec(op, c.client, []string{key}, []string{rand.Text(), c.ttl, c.limit}).ToArray()
	})
	if admitted {
		if err := budgetError(ctx); err != nil {
			return nil, err
		}
		switch {
		case cacheErr != nil:
			c.record(InfrastructureFailure, time.Since(start))
		case len(response) == 2:
			f, errF := response[0].ToString()
			data, errD := response[1].ToString()
			if errF == nil && errD == nil && len(data) <= c.maxValue {
				value := []byte(data)
				if valid == nil || valid(value) {
					if cause := budgetError(ctx); cause != nil {
						return nil, cause
					}
					c.record(Hit, time.Since(start))
					return value, nil
				}
				c.record(Corrupted, time.Since(start))
				_, repairErr, admitted := runCacheOp(c, ctx, func(op context.Context) (int64, error) {
					return evictCorrupt.Exec(op, c.client, []string{key}, []string{f, data}).AsInt64()
				})
				if !admitted {
					c.record(CacheSaturated, time.Since(start))
				} else if repairErr != nil {
					c.record(InfrastructureFailure, time.Since(start))
				}
			} else {
				c.record(Corrupted, time.Since(start))
			}
		case len(response) == 1:
			fence, _ = response[0].ToString()
		}
	} else {
		c.record(CacheSaturated, time.Since(start))
	}
	if fence != "" {
		c.record(Miss, time.Since(start))
	} else {
		c.record(Bypass, time.Since(start))
		c.record(Fallback, time.Since(start))
	}
	value, err := c.loadPrimary(ctx, scope, source, valid)
	if err != nil {
		return nil, err
	}
	if fence != "" {
		filled := false
		if len(value) <= c.maxValue {
			// Own an immutable copy before the caller can reuse its buffer.
			bytes := string(value)
			n, err, admitted := runCacheOp(c, ctx, func(op context.Context) (int64, error) {
				return fill.Exec(op, c.client, []string{key}, []string{fence, bytes, c.ttl}).AsInt64()
			})
			filled = err == nil && admitted && n == 1
			if !admitted {
				c.record(CacheSaturated, time.Since(start))
			} else if err != nil {
				c.record(InfrastructureFailure, time.Since(start))
			}
		}
		if !filled {
			c.record(FillSkipped, time.Since(start))
		}
	}
	if err := budgetError(ctx); err != nil {
		return nil, err
	}
	return value, nil
}

func (c *Cache) loadPrimary(ctx context.Context, scope Scope, source func(context.Context, Scope) ([]byte, error), valid func([]byte) bool) ([]byte, error) {
	if err := budgetError(ctx); err != nil {
		return nil, err
	}
	select {
	case c.sourceInFlight <- struct{}{}:
		defer func() { <-c.sourceInFlight }()
	default:
		c.record(SourceSaturated, 0)
		return nil, ErrSourceBusy
	}
	start := time.Now()
	op, cancel := context.WithTimeout(ctx, c.sourceTimeout)
	defer cancel()
	value, err := source(op, scope)
	c.record(SourceLoad, time.Since(start))
	if cause := budgetError(op); cause != nil {
		return nil, cause
	}
	if err != nil {
		return nil, err
	}
	if valid != nil && !valid(value) {
		return nil, ErrInvalidContent
	}
	if cause := budgetError(op); cause != nil {
		return nil, cause
	}
	return value, nil
}

// InvalidateAfterCommit evicts and temporarily seals a previous revision. Call only after a
// known commit. A failure is surfaced for monitoring, not for retrying the DB
// mutation. New readers use the durable new revision even if Valkey is down.
func (c *Cache) InvalidateAfterCommit(parent context.Context, previous Scope) error {
	start := time.Now()
	ctx, finish, err := c.callContext(parent)
	if err != nil {
		c.record(InvalidationFailed, time.Since(start))
		return err
	}
	defer finish()
	key, err := c.key(previous)
	if err != nil {
		return err
	}
	_, cacheErr, admitted := runCacheOp(c, ctx, func(op context.Context) (int64, error) {
		return invalidate.Exec(op, c.client, []string{key}, []string{c.ttl}).AsInt64()
	})
	if admitted && cacheErr == nil {
		c.record(Invalidated, time.Since(start))
		return nil
	}
	if !admitted {
		c.record(CacheSaturated, time.Since(start))
	} else {
		c.record(InfrastructureFailure, time.Since(start))
	}
	c.record(InvalidationFailed, time.Since(start))
	if err := budgetError(ctx); err != nil {
		return err
	}
	return ErrUnavailable
}

// socketBudget exposes the physical I/O limit to the SDK. An earlier
// request deadline still closes Done and sets Err: it stops the caller's
// wait and prevents a further command (e.g. NOSCRIPT fallback). A synchronous
// socket exchange already in progress can drain until its own deadline.
type socketBudget struct {
	context.Context
	until time.Time
}

func (b socketBudget) Deadline() (time.Time, bool) { return b.until, true }

// An admission slot is held for the entire synchronous exchange, including
// a handshake, until a reply arrives or the SDK closes the failed wire.
// Caller cancellation does not queue detached SDK response readers.
func runCacheOp[T any](c *Cache, parent context.Context, fn func(context.Context) (T, error)) (T, error, bool) {
	var zero T
	if err := budgetError(parent); err != nil {
		return zero, err, true
	}
	c.workerMu.Lock()
	if c.life != nil && c.life.Err() != nil {
		c.workerMu.Unlock()
		return zero, ErrClosed, true
	}
	select {
	case c.inFlight <- struct{}{}:
		c.workers.Add(1)
	default:
		c.workerMu.Unlock()
		return zero, nil, false
	}
	c.workerMu.Unlock()
	until := time.Now().Add(c.timeout)
	op, cancel := context.WithDeadline(parent, until)
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer c.workers.Done()
		value, err := fn(socketBudget{Context: op, until: until})
		// Release the slot without canceling the context before the result
		// is published, so the waiting caller sees the real outcome.
		<-c.inFlight
		done <- result{value, err}
	}()
	defer cancel()
	select {
	case <-op.Done():
		return zero, budgetError(op), true
	case r := <-done:
		if cause := budgetError(op); cause != nil {
			return zero, cause, true
		}
		return r.value, r.err, true
	}
}

func (c *Cache) record(v Outcome, elapsed time.Duration) {
	if c.observe != nil {
		c.observe(v)
	}
	if c.observeEvent != nil {
		c.observeEvent(Event{Outcome: v, Duration: elapsed})
	}
}
