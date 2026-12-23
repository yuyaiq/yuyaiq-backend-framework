// Package valkeybff implements a bounded, opt-in, single-writer BFF store.
// Promotion and continuity are deployment responsibilities, not Valkey client features.
package valkeybff

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/bff"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient"
	"github.com/valkey-io/valkey-go"
)

const maxRecord = 512 << 10
const maxRealm = 8 << 20
const maxMarkers = 10000

type Config struct {
	// Address is one fixed TLS destination, never a discovery endpoint or a read replica.
	// The external authority must bind Writer to this destination and fence it on succession.
	Address                  string
	TLS                      *tls.Config
	Username                 string
	Password                 oauthclient.Secret
	Namespace, Epoch, Writer string
	Continuity               bff.ContinuityAuthority
	MetadataProtector        oauthclient.KeyProtector
	FederationIndexKey       oauthclient.Secret
	Capacity                 int
	Timeout, IdleCeiling     time.Duration
}

type Store struct {
	cfg        Config
	client     valkey.Client
	key        string
	sessionCAS bool
}

var _ bff.EnterpriseStore = (*Store)(nil)
var _ bff.FederatedStore = (*Store)(nil)

func New(c Config) (*Store, error) {
	h, p, e := net.SplitHostPort(c.Address)
	if e != nil || h == "" || p == "" || c.TLS == nil || c.TLS.ServerName == "" || c.TLS.InsecureSkipVerify ||
		(c.TLS.MaxVersion != 0 && c.TLS.MaxVersion < tls.VersionTLS12) ||
		!label(c.Namespace) || !label(c.Epoch) || !label(c.Writer) || c.Continuity == nil || c.MetadataProtector == nil ||
		(!c.FederationIndexKey.Empty() && len(c.FederationIndexKey.Reveal()) < 32) ||
		c.Capacity < 1 || c.Capacity > 10000 || c.Timeout <= 0 || c.Timeout > 30*time.Second ||
		c.IdleCeiling <= 0 || c.IdleCeiling > 24*time.Hour {
		return nil, bff.ErrConfig
	}
	tc := c.TLS.Clone()
	if tc.MinVersion < tls.VersionTLS12 {
		tc.MinVersion = tls.VersionTLS12
	}
	cl, e := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{c.Address}, TLSConfig: tc, Username: c.Username, Password: c.Password.Reveal(),
		Dialer: net.Dialer{Timeout: c.Timeout}, ConnWriteTimeout: c.Timeout,
		ForceSingleClient: true, DisableCache: true, DisableRetry: true,
		// This store has one fixed writer. Use one pipeline per Store so a
		// broken transport invalidates the single path rather than leaving
		// other stale sockets to fail subsequent independent transactions.
		// valkey-go reconnects for a later command; do not retry this one.
		PipelineMultiplex: -1,
	})
	if e != nil {
		return nil, bff.ErrStore
	}
	c.Password = oauthclient.Secret{}
	return &Store{cfg: c, client: cl, key: "ybf:bff:v1:" + c.Namespace + ":" + c.Epoch}, nil
}
func (s *Store) Close() { s.client.Close() }
func label(v string) bool {
	if len(v) < 1 || len(v) > 96 {
		return false
	}
	for _, c := range v {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", c) {
			return false
		}
	}
	return true
}

type realm struct {
	Version      int
	Revision     string
	LastMutation time.Time
	Federation   string
	Sessions     map[string]row
	Transactions map[string]transaction
	Closed       map[string]bool
	Events       map[string]federatedEvent
}
type transaction struct {
	Proof string
	Data  []byte
	Until time.Time
}

func (s *Store) empty() *realm {
	r := &realm{Version: 1, Sessions: map[string]row{}, Transactions: map[string]transaction{}, Closed: map[string]bool{}, Events: map[string]federatedEvent{}}
	if s.FederationReady() {
		r.Federation = s.index("key-check")
	}
	return r
}

// Initialize provisions an empty, never-used authorized epoch. It cannot reset
// existing state. Never reprovision a missing key in a previously served epoch.
func (s *Store) Initialize(ctx context.Context) error {
	return s.transact(ctx, true, func(_ context.Context, _ *realm, _ time.Time) (time.Time, error) { return time.Time{}, nil })
}

// A single bounded realm record makes multi-index mutations one atomic write.
// There is no automatic retry of a conflict, lost reply, callback or mutation.
const readRealm = `#!lua
if not string.find(redis.call('INFO', 'replication'), '\r\nrole:master\r\n', 1, true) then return {} end
if redis.call('STRLEN', KEYS[1]) > tonumber(ARGV[1]) then return {} end
local tm = redis.call('TIME')
return {redis.call('GET', KEYS[1]) or '', tm[1], tm[2]}
`
const commitRealm = `#!lua
if not string.find(redis.call('INFO', 'replication'), '\r\nrole:master\r\n', 1, true) then return 0 end
if redis.call('STRLEN', KEYS[1]) > tonumber(ARGV[5]) then return 0 end
local current = redis.call('GET', KEYS[1]) or ''
if current ~= ARGV[1] then return 0 end
local tm = redis.call('TIME')
local us = tonumber(tm[1]) * 1000000 + tonumber(tm[2])
if us < tonumber(ARGV[4]) then return 0 end
local until_at = tonumber(ARGV[3])
if until_at ~= 0 and us >= until_at then return 0 end
if ARGV[2] ~= '' then redis.call('SET', KEYS[1], ARGV[2]) end
return 1
`

func (s *Store) transact(ctx context.Context, initialize bool, fn func(context.Context, *realm, time.Time) (time.Time, error)) (err error) {
	return s.withGuard(ctx, func(ctx context.Context, outcome *bff.ContinuityOutcome) error {
		if s.sessionCAS {
			return s.transactHash(ctx, initialize, fn, outcome)
		}
		return s.transactRealm(ctx, initialize, fn, outcome)
	})
}

func (s *Store) withGuard(ctx context.Context, run func(context.Context, *bff.ContinuityOutcome) error) (err error) {
	if ctx == nil {
		return bff.ErrStore
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()
	g, e := s.cfg.Continuity.Acquire(ctx, bff.ContinuityScope{Namespace: s.cfg.Namespace, Epoch: s.cfg.Epoch, Writer: s.cfg.Writer})
	if e != nil || g == nil {
		return bff.ErrContinuityUnaccredited
	}
	outcome := bff.ContinuityNotCommitted
	defer func() {
		if g.Finish(outcome) != nil {
			if outcome == bff.ContinuityNotCommitted {
				err = bff.ErrContinuityUnaccredited
			} else {
				err = bff.ErrWriteUncertain
			}
		}
	}()
	if ctx.Err() != nil {
		return bff.ErrStore
	}
	return run(ctx, &outcome)
}

func (s *Store) transactRealm(ctx context.Context, initialize bool, fn func(context.Context, *realm, time.Time) (time.Time, error), outcome *bff.ContinuityOutcome) error {
	reply, e := s.client.Do(ctx, s.client.B().Eval().Script(readRealm).Numkeys(1).Key(s.key).Arg(strconv.Itoa(maxRealm)).Build()).ToArray()
	if e != nil || len(reply) != 3 {
		return bff.ErrStore
	}
	prior, e := reply[0].ToString()
	if e != nil || len(prior) > maxRealm {
		return bff.ErrStore
	}
	sec, e := reply[1].AsInt64()
	if e != nil {
		return bff.ErrStore
	}
	usec, e := reply[2].AsInt64()
	if e != nil {
		return bff.ErrStore
	}
	now := time.Unix(sec, usec*1000).UTC()
	r := s.empty()
	if initialize {
		if prior != "" {
			return bff.ErrStore
		}
	} else {
		var stored realm
		if prior == "" || json.Unmarshal([]byte(prior), &stored) != nil || stored.Version != 1 ||
			stored.Revision == "" || stored.LastMutation.IsZero() || now.Before(stored.LastMutation) ||
			stored.Sessions == nil || stored.Transactions == nil || stored.Closed == nil || stored.Events == nil ||
			subtle.ConstantTimeCompare([]byte(stored.Federation), []byte(r.Federation)) != 1 {
			return bff.ErrStore
		}
		r = &stored
	}
	until, e := fn(ctx, r, now)
	if e != nil || ctx.Err() != nil {
		return bff.ErrStore
	}
	data, e := json.Marshal(r)
	if e != nil || len(data) > maxRealm {
		return bff.ErrStore
	}
	next := ""
	if string(data) != prior {
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return bff.ErrStore
		}
		r.Revision = hex.EncodeToString(nonce[:])
		r.LastMutation = now
		data, e = json.Marshal(r)
		if e != nil || len(data) > maxRealm {
			return bff.ErrStore
		}
		next = string(data)
		*outcome = bff.ContinuityResultUncertain
	}
	expiration := "0"
	if !until.IsZero() {
		expiration = micro(until)
	}
	n, e := s.client.Do(ctx, s.client.B().Eval().Script(commitRealm).Numkeys(1).Key(s.key).Arg(prior, next, expiration, micro(now), strconv.Itoa(maxRealm)).Build()).AsInt64()
	if e != nil {
		if next != "" {
			return bff.ErrWriteUncertain
		}
		return bff.ErrStore
	}
	if n != 1 {
		*outcome = bff.ContinuityNotCommitted
		return bff.ErrStore
	}
	if next != "" {
		*outcome = bff.ContinuityCommitted
	}
	return nil
}

func micro(t time.Time) string { return strconv.FormatInt(t.UnixMicro(), 10) }
