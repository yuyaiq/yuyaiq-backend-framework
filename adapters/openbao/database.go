package baox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	bao "github.com/openbao/openbao/api/v2"
)

const (
	dbRetryDelay = 250 * time.Millisecond
	dbUseMargin  = 100 * time.Millisecond
)

var (
	ErrDatabaseLease = errors.New("OpenBao returned an unusable database lease")
	errCannotRenew   = errors.New("OpenBao database lease cannot be renewed")
)

// DatabaseConfig selects an existing Database Secrets Engine mount and role.
// MaxAge caps local reuse since issuance (default one day, maximum seven).
// OpenBao can expire or revoke a lease sooner. It remains the TTL authority.
type DatabaseConfig struct {
	Mount, Role string
	MaxAge      time.Duration
}

// DatabaseSource manages one PostgreSQL principal independently of other
// sources. It implements postgres.CredentialSource without an SDK dependency
// in core. The owner must Close it after draining the associated pool.
type DatabaseSource struct {
	client     *Client
	path       string
	maxAge     time.Duration
	life       context.Context
	cancel     context.CancelFunc
	stopClient func() bool

	mu         sync.Mutex
	lease      leaseState
	generation uint64
	pending    chan struct{}
	retryAt    time.Time
	lastErr    error
}

type leaseState struct {
	id, user                string
	password                []byte
	generation              uint64
	expires, renewAt, limit time.Time
	renewable               bool
}

func (l leaseState) valid(now time.Time) bool {
	return l.generation != 0 && now.Add(dbUseMargin).Before(l.expires)
}

// NewDatabaseSource performs no I/O. Credentials are obtained on first use;
// owner is the service lifetime, not a request or startup context.
func (c *Client) NewDatabaseSource(owner context.Context, config DatabaseConfig) (*DatabaseSource, error) {
	if owner == nil || !validPath(config.Mount) || !validPath(config.Role) || strings.Contains(config.Role, "/") {
		return nil, ErrConfig
	}
	if config.MaxAge == 0 {
		config.MaxAge = 24 * time.Hour
	}
	if config.MaxAge < time.Second || config.MaxAge > 7*24*time.Hour {
		return nil, ErrConfig
	}
	if err := owner.Err(); err != nil {
		return nil, err
	}
	if c.life.Err() != nil {
		return nil, ErrClosed
	}
	life, cancel := context.WithCancel(owner)
	s := &DatabaseSource{client: c, path: config.Mount + "/creds/" + config.Role, maxAge: config.MaxAge, life: life, cancel: cancel}
	s.stopClient = context.AfterFunc(c.life, cancel)
	context.AfterFunc(life, func() {
		s.mu.Lock()
		s.clearLocked()
		s.mu.Unlock()
	})
	return s, nil
}

// Credentials returns a caller-owned password buffer. The generation
// identifies the current local credential, not the upstream lease ID.
func (s *DatabaseSource) Credentials(ctx context.Context) (string, []byte, uint64, error) {
	return s.get(ctx, true)
}

// Current performs the same acquisition/renewal without a password copy.
func (s *DatabaseSource) Current(ctx context.Context) (uint64, error) {
	_, _, generation, err := s.get(ctx, false)
	return generation, err
}

// Valid makes no network call. It reports only known local usability.
func (s *DatabaseSource) Valid(generation uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.life.Err() == nil && s.client.life.Err() == nil && s.lease.generation == generation && s.lease.valid(time.Now())
}

// Reject invalidates only the exact generation which failed authentication.
// It does not revoke anything remotely.
func (s *DatabaseSource) Reject(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation != 0 && s.lease.generation == generation {
		s.clearLocked()
		s.retryAt = time.Now().Add(dbRetryDelay)
	}
}

func (s *DatabaseSource) clearLocked() {
	clear(s.lease.password)
	s.lease = leaseState{}
}

// Close cancels and joins the one possible shared flight, without revocation.
func (s *DatabaseSource) Close() {
	s.stopClient()
	s.cancel()
	s.mu.Lock()
	s.clearLocked()
	current := s.pending
	s.mu.Unlock()
	if current != nil {
		<-current
	}
}

func (s *DatabaseSource) get(ctx context.Context, copyPassword bool) (string, []byte, uint64, error) {
	waited := false
	for {
		s.mu.Lock()
		now := time.Now()
		if s.life.Err() != nil || s.client.life.Err() != nil {
			s.mu.Unlock()
			return "", nil, 0, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return "", nil, 0, err
		}
		valid := s.lease.valid(now)
		if valid && (!s.lease.renewable || now.Before(s.lease.renewAt) || now.Before(s.retryAt) || waited) {
			var password []byte
			if copyPassword {
				password = bytes.Clone(s.lease.password)
			}
			user, generation := s.lease.user, s.lease.generation
			s.mu.Unlock()
			return user, password, generation, nil
		}
		flight := s.pending
		if flight == nil {
			// A completed caller never starts a second flight. Subsequent
			// requests may recover after cooldown, not within a busy loop.
			if waited || now.Before(s.retryAt) {
				err := s.lastErr
				if err == nil {
					err = ErrDatabaseLease
				}
				s.mu.Unlock()
				return "", nil, 0, err
			}
			flight = make(chan struct{})
			s.pending = flight
			generation, id, limit := s.lease.generation, s.lease.id, s.lease.limit
			if !valid {
				s.clearLocked()
				generation, id = 0, ""
			}
			go s.refresh(flight, generation, id, limit)
		}
		s.mu.Unlock()
		select {
		case <-flight:
			waited = true
		case <-ctx.Done():
			return "", nil, 0, ctx.Err()
		case <-s.life.Done():
			return "", nil, 0, ErrClosed
		}
	}
}

func (s *DatabaseSource) refresh(flight chan struct{}, generation uint64, id string, limit time.Time) {
	ctx, cancel := context.WithTimeout(s.life, s.client.timeout)
	defer cancel()
	var result leaseState
	var err error
	if generation != 0 {
		result, err = s.request(ctx, id, limit)
		if errors.Is(err, errCannotRenew) {
			s.Reject(generation)
			generation = 0
		}
	}
	if generation == 0 {
		result, err = s.request(ctx, "", time.Time{})
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(flight)
	s.pending = nil
	switch {
	case s.life.Err() != nil || s.client.life.Err() != nil:
		clear(result.password)
		return
	case ctx.Err() != nil && err == nil:
		err = classify(ctx, ctx.Err(), false)
	case generation != 0 && generation != s.lease.generation:
		err = ErrDatabaseLease
	}
	s.lastErr = err
	if err != nil {
		clear(result.password)
		s.retryAt = time.Now().Add(dbRetryDelay)
		return
	}
	s.retryAt = time.Time{}
	if generation == 0 {
		s.clearLocked()
		s.generation++
		result.generation = s.generation
		s.lease = result
	} else {
		s.lease.expires = result.expires
		s.lease.renewAt = result.renewAt
		if earliest := time.Now().Add(dbRetryDelay); earliest.After(s.lease.renewAt) {
			s.lease.renewAt = earliest
		}
		s.lease.renewable = result.renewable
	}
}

// request reuses the bounded client and token lifecycle without changing
// token-renewal semantics. Non-success response bodies never become errors.
func (s *DatabaseSource) request(ctx context.Context, id string, limit time.Time) (leaseState, error) {
	c := s.client
	if err := c.ready(ctx); err != nil {
		return leaseState{}, err
	}
	start := time.Now()
	var response *bao.Response
	var err error
	if id == "" {
		limit = start.Add(s.maxAge)
		response, err = c.sdk.Logical().ReadRawWithContext(ctx, s.path)
	} else {
		req := c.sdk.NewRequest(http.MethodPut, "/v1/sys/leases/renew")
		if req.SetJSONBody(map[string]string{"lease_id": id}) != nil {
			return leaseState{}, ErrDatabaseLease
		}
		response, err = c.sdk.RawRequestWithContext(ctx, req)
	}
	if response != nil {
		defer response.Body.Close()
	}
	if ctx.Err() != nil {
		return leaseState{}, classify(ctx, ctx.Err(), false)
	}
	if err != nil {
		var re *bao.ResponseError
		if id != "" && errors.As(err, &re) && (re.StatusCode == http.StatusBadRequest || re.StatusCode == http.StatusNotFound) {
			return leaseState{}, errCannotRenew
		}
		return leaseState{}, classify(ctx, err, false)
	}
	var reply struct {
		LeaseID       string                              `json:"lease_id"`
		LeaseDuration int64                               `json:"lease_duration"`
		Renewable     *bool                               `json:"renewable"`
		Data          struct{ Username, Password string } `json:"data"`
	}
	if response == nil {
		return leaseState{}, ErrDatabaseLease
	}
	decoder := json.NewDecoder(response.Body)
	if decoder.Decode(&reply) != nil || decoder.Decode(new(json.RawMessage)) != io.EOF ||
		reply.Renewable == nil || !validPath(reply.LeaseID) || !strings.HasPrefix(reply.LeaseID, s.path+"/") ||
		id != "" && reply.LeaseID != id || reply.LeaseDuration <= 0 || reply.LeaseDuration > maxTTLSeconds {
		return leaseState{}, ErrDatabaseLease
	}
	expires := start.Add(time.Duration(reply.LeaseDuration) * time.Second)
	localCap := !expires.Before(limit)
	if localCap {
		expires = limit
	}
	if !time.Now().Add(dbUseMargin).Before(expires) {
		if id != "" && !time.Now().Add(dbUseMargin).Before(limit) {
			return leaseState{}, errCannotRenew
		}
		return leaseState{}, ErrDatabaseLease
	}
	lease := leaseState{id: reply.LeaseID, expires: expires, limit: limit, renewable: *reply.Renewable && !localCap,
		renewAt: expires.Add(-expires.Sub(start) / 3)}
	if id == "" {
		user, password := reply.Data.Username, reply.Data.Password
		if len(user) == 0 || len(user) > 63 ||
			strings.ContainsFunc(user, func(r rune) bool { return r < 32 || r == 127 }) ||
			len(password) == 0 || len(password) > 8192 || strings.ContainsRune(password, 0) {
			return leaseState{}, ErrDatabaseLease
		}
		lease.user, lease.password = user, []byte(password)
	}
	return lease, nil
}
