package postgres

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

var (
	ErrConfig      = errors.New("invalid structured PostgreSQL configuration")
	ErrCredentials = errors.New("PostgreSQL credentials unavailable")
	ErrConnect     = errors.New("PostgreSQL connection unavailable")
)

// PasswordSource supplies caller-owned bytes for a single new physical
// connection. Implementations must respect the context's deadline.
type PasswordSource func(ctx context.Context) (secret []byte, err error)

// CredentialSource serves one pool and one database principal. Generations
// are nonzero, stable across renewals, and never reused across reissuance.
// Methods must be safe for concurrent use. Valid and Reject must not do I/O.
type CredentialSource interface {
	Credentials(context.Context) (username string, password []byte, generation uint64, err error)
	Current(context.Context) (generation uint64, err error)
	Valid(generation uint64) bool
	Reject(generation uint64)
}

// Config opts into structured connectivity. Zero SSLMode means verify-full.
// Exactly one credential source is required; Username is set only for a fixed
// principal. Zero idle/lifetime bounds select native pgx defaults.
type Config struct {
	Host, Database, Username                         string
	Port                                             uint16
	SSLMode, CAFile                                  string
	AllowLoopbackPlaintext                           bool
	MaxConnections                                   int32
	ConnectTimeout, MaxConnLifetime, MaxConnIdleTime time.Duration
	Password                                         string
	PasswordSource                                   PasswordSource
	CredentialSource                                 CredentialSource
}

// FilePassword uses the deployment-managed local file policy in secureconfig.
// The path is not included in errors. File bytes are not trimmed or rewritten.
func FilePassword(path string, maxBytes int) PasswordSource {
	return func(ctx context.Context) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := secureconfig.ReadSecretFile("postgres.password", path, secureconfig.FileOptions{MaxBytes: maxBytes})
		if ctx.Err() != nil {
			clear(value)
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, ErrCredentials
		}
		return value, nil
	}
}

// OpenConfigured pings before returning. ctx bounds startup, not the lifetime
// of the pool. Close the native pool after draining acquisitions and before
// closing its credential source. Do not expose raw errors from SQL operations.
func OpenConfigured(ctx context.Context, settings Config) (*pgxpool.Pool, error) {
	cfg, err := configured(settings)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, settings.ConnectTimeout)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, sanitized(ctx, err, ErrConnect)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		if errors.Is(err, ErrCredentials) {
			return nil, sanitized(ctx, err, ErrCredentials)
		}
		return nil, sanitized(ctx, err, ErrConnect)
	}
	return pool, nil
}

func configured(c Config) (*pgxpool.Config, error) {
	kind, loopback := secureconfig.ClassifyHost(c.Host)
	if kind == secureconfig.HostInvalid || c.Port == 0 || !identifier(c.Database) ||
		c.MaxConnections < 1 || c.ConnectTimeout <= 0 || c.ConnectTimeout > time.Minute ||
		c.MaxConnLifetime < 0 || c.MaxConnIdleTime < 0 || os.Getenv("PGSERVICE") != "" {
		return nil, ErrConfig
	}
	fixed := c.CredentialSource == nil
	if fixed && (!identifier(c.Username) || (c.Password != "") == (c.PasswordSource != nil) ||
		c.Password != "" && !validPassword(c.Password)) ||
		!fixed && (c.Username != "" || c.PasswordSource != nil || c.Password != "") {
		return nil, ErrConfig
	}
	// Parse a constant, credential-free template for pgx's required private
	// defaults. Pin parser settings and replace any environment runtime params.
	// An explicit empty sslrootcert overrides both PGSSLROOTCERT and pgx's
	// home default. pgx loads this field before checking sslmode=disable.
	// The template is never used to connect; TLS is installed below.
	cfg, err := pgxpool.ParseConfig("host=127.0.0.1 port=5432 user=ybf dbname=ybf password=ybf-template " +
		"sslmode=disable sslrootcert='' sslcertmode=disable target_session_attrs=any min_protocol_version=3.0 " +
		"max_protocol_version=3.0 channel_binding=prefer require_auth=scram-sha-256 connect_timeout=1 sslnegotiation=postgres")
	if err != nil || os.Getenv("PGSERVICE") != "" {
		return nil, ErrConfig
	}
	cc := &cfg.ConnConfig.Config
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = c.Host, c.Port, c.Database, c.Username, ""
	cc.RuntimeParams = map[string]string{}
	cc.Fallbacks = nil
	cc.ConnectTimeout = c.ConnectTimeout
	cc.DialFunc = (&net.Dialer{Timeout: c.ConnectTimeout}).DialContext
	switch c.SSLMode {
	case "", "verify-full":
		if c.AllowLoopbackPlaintext {
			return nil, ErrConfig
		}
		cc.TLSConfig, err = tlsconfig.Client(tlsconfig.ClientConfig{RootCAFile: c.CAFile, ServerName: c.Host})
		if err != nil {
			return nil, ErrConfig
		}
	case "disable":
		if !c.AllowLoopbackPlaintext || !loopback || kind != secureconfig.HostIP || c.CAFile != "" ||
			secureconfig.RequireLoopbackPlaintext("postgres.endpoint", net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port))), secureconfig.Plaintext) != nil {
			return nil, ErrConfig
		}
	default:
		return nil, ErrConfig
	}
	cfg.MaxConns = c.MaxConnections
	if c.MaxConnLifetime > 0 {
		cfg.MaxConnLifetime = c.MaxConnLifetime
	}
	if c.MaxConnIdleTime > 0 {
		cfg.MaxConnIdleTime = c.MaxConnIdleTime
	}
	if fixed {
		cc.Password = c.Password
		if c.PasswordSource != nil {
			source := c.PasswordSource
			cfg.BeforeConnect = func(ctx context.Context, config *pgx.ConnConfig) error {
				ctx, cancel := context.WithTimeout(ctx, c.ConnectTimeout)
				defer cancel()
				secret, err := source(ctx)
				defer clear(secret)
				if err != nil || ctx.Err() != nil || !validPassword(string(secret)) {
					return sanitized(ctx, err, ErrCredentials)
				}
				config.Password = string(secret)
				return nil
			}
		}
	} else {
		installCredentialHooks(cfg, c.CredentialSource, c.ConnectTimeout)
	}
	return cfg, nil
}

func identifier(s string) bool {
	return len(s) > 0 && len(s) <= 63 && !strings.ContainsFunc(s, func(r rune) bool { return r < 32 || r == 127 })
}

func validPassword(s string) bool {
	return len(s) > 0 && len(s) <= secureconfig.MaxSecretBytes && !strings.ContainsRune(s, 0)
}

func sanitized(ctx context.Context, err, public error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled), errors.Is(err, context.Canceled):
		return errors.Join(public, context.Canceled)
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return errors.Join(public, context.DeadlineExceeded)
	default:
		return public
	}
}

const generationKey = "ybf.postgres.credential-generation"

func installCredentialHooks(cfg *pgxpool.Config, source CredentialSource, timeout time.Duration) {
	cfg.BeforeConnect = func(ctx context.Context, config *pgx.ConnConfig) error {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		user, secret, generation, err := source.Credentials(ctx)
		defer clear(secret)
		if err != nil || ctx.Err() != nil || !identifier(user) || !validPassword(string(secret)) ||
			generation == 0 || !source.Valid(generation) {
			return sanitized(ctx, err, ErrCredentials)
		}
		config.User, config.Password = user, string(secret)
		config.ValidateConnect = func(_ context.Context, conn *pgconn.PgConn) error {
			if !source.Valid(generation) {
				return ErrCredentials
			}
			conn.CustomData()[generationKey] = generation
			return nil
		}
		config.Tracer = connectObserver{source, generation}
		return nil
	}
	generation := func(conn *pgx.Conn) uint64 {
		value, _ := conn.PgConn().CustomData()[generationKey].(uint64)
		return value
	}
	cfg.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		current, err := source.Current(ctx)
		if err != nil || ctx.Err() != nil {
			return source.Valid(generation(conn)), sanitized(ctx, err, ErrCredentials)
		}
		return current != 0 && current == generation(conn) && source.Valid(current), nil
	}
	cfg.AfterRelease = func(conn *pgx.Conn) bool {
		return source.Valid(generation(conn))
	}
}

type connectObserver struct {
	source     CredentialSource
	generation uint64
}

func (o connectObserver) TraceConnectStart(ctx context.Context, _ pgx.TraceConnectStartData) context.Context {
	return ctx
}
func (o connectObserver) TraceConnectEnd(_ context.Context, data pgx.TraceConnectEndData) {
	var remote *pgconn.PgError
	if errors.As(data.Err, &remote) && (remote.Code == "28P01" || remote.Code == "28000") {
		o.source.Reject(o.generation)
	}
}
func (o connectObserver) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}
func (o connectObserver) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
