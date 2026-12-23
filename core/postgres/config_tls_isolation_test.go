//go:build linux

package postgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func r1TestCA(t *testing.T, serial int64) (string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("generate test CA key")
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "YBF test CA"},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal("generate test CA")
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	file := filepath.Join(t.TempDir(), "ca.pem")
	if os.WriteFile(file, encoded, 0o600) != nil {
		t.Fatal("write public test CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(encoded) {
		t.Fatal("build expected test CA set")
	}
	return file, roots
}

func r1InvalidRoot(t *testing.T, path string) {
	t.Helper()
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil || os.WriteFile(path, []byte("invalid synthetic certificate"), 0o600) != nil {
		t.Fatal("write invalid root fixture")
	}
}

func r1WatchRoot(t *testing.T, path string) func() {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal("initialize root file observation")
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if _, err := syscall.InotifyAddWatch(fd, path, syscall.IN_OPEN); err != nil {
		t.Fatal("observe synthetic root file")
	}
	return func() {
		t.Helper()
		var buffer [4096]byte
		if n, err := syscall.Read(fd, buffer[:]); n > 0 || !errors.Is(err, syscall.EAGAIN) {
			t.Fatal("structured configuration opened the ambient root")
		}
		// Positive control confirms an actual open reaches this watch.
		f, err := os.Open(path)
		if err != nil {
			t.Fatal("open positive control")
		}
		_ = f.Close()
		if n, err := syscall.Read(fd, buffer[:]); err != nil || n < syscall.SizeofInotifyEvent {
			t.Fatal("root file observation did not see positive control")
		}
	}
}

func TestR1StructuredRootIsolation(t *testing.T) {
	t.Setenv("PGSERVICE", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PGSSLROOTCERT", "")
	explicit, roots := r1TestCA(t, 1)
	alternate, _ := r1TestCA(t, 2)
	invalid := filepath.Join(t.TempDir(), "invalid.pem")
	r1InvalidRoot(t, invalid)
	missing := filepath.Join(t.TempDir(), "missing.pem")

	check := func(t *testing.T, c Config, want *x509.CertPool) {
		t.Helper()
		got, err := configured(c)
		if err != nil {
			t.Fatal("ambient root prevented valid structured configuration")
		}
		cc := got.ConnConfig
		if cc.TLSConfig == nil || cc.TLSConfig.InsecureSkipVerify || cc.TLSConfig.ServerName != c.Host ||
			len(cc.Fallbacks) != 0 || !want.Equal(cc.TLSConfig.RootCAs) || cc.TLSConfig.MinVersion != tls.VersionTLS13 {
			t.Fatal("final structured TLS policy or trust roots changed")
		}
	}
	for _, tc := range []struct {
		name, ambient string
		combin, watch bool
	}{
		{"invalid_environment_root", invalid, false, true},
		{"missing_environment_root", missing, false, false},
		{"different_valid_root", alternate, false, true},
		{"combined_environment_tls", invalid, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGSSLROOTCERT", tc.ambient)
			if tc.combin {
				for key, value := range map[string]string{
					"PGSSLMODE": "disable", "PGSSLCERTMODE": "invalid", "PGSSLSNI": "0",
					"PGSSLKEY": missing, "PGSSLCERT": missing, "PGSSLNEGOTIATION": "direct",
					"PGREQUIREAUTH": "invalid", "PGCHANNELBINDING": "disable",
				} {
					t.Setenv(key, value)
				}
			}
			c := testConfig()
			c.CAFile = explicit
			if tc.watch {
				checkNoOpen := r1WatchRoot(t, tc.ambient)
				check(t, c, roots)
				checkNoOpen()
			} else {
				check(t, c, roots)
			}
		})
	}
	t.Run("invalid_home_root", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		path := filepath.Join(home, ".postgresql", "root.crt")
		r1InvalidRoot(t, path)
		checkNoOpen := r1WatchRoot(t, path)
		c := testConfig()
		c.CAFile = explicit
		check(t, c, roots)
		checkNoOpen()
	})
	t.Run("explicit_root_fail_closed", func(t *testing.T) {
		t.Setenv("PGSSLROOTCERT", alternate)
		for _, path := range []string{invalid, missing} {
			c := testConfig()
			c.CAFile = path
			if got, err := configured(c); got != nil || err != ErrConfig {
				t.Fatal("explicit CA failure must return only ErrConfig")
			}
		}
	})
	t.Run("system_trust_not_ambient_pgx_root", func(t *testing.T) {
		t.Setenv("PGSSLROOTCERT", alternate)
		check(t, testConfig(), nil)
	})
}

func TestR1ConcurrentStructuredTrust(t *testing.T) {
	t.Setenv("PGSERVICE", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PGSSLROOTCERT", filepath.Join(t.TempDir(), "missing.pem"))
	a, ar := r1TestCA(t, 1)
	b, br := r1TestCA(t, 2)
	before := os.Environ()
	slices.Sort(before)

	const readers = 40
	start := make(chan struct{})
	result := make(chan bool, readers)
	for i := range readers {
		go func() {
			<-start
			c := testConfig()
			c.CAFile = a
			want := ar
			if i%2 != 0 {
				c.Host, c.CAFile, want = "::1", b, br
			}
			got, err := configured(c)
			result <- err == nil && got.ConnConfig.TLSConfig != nil &&
				got.ConnConfig.TLSConfig.ServerName == c.Host &&
				want.Equal(got.ConnConfig.TLSConfig.RootCAs) && len(got.ConnConfig.Fallbacks) == 0
		}()
	}
	close(start)
	for range readers {
		if !<-result {
			t.Error("concurrent structured configuration used the wrong hostname or trust pool")
		}
	}
	after := os.Environ()
	slices.Sort(after)
	if !slices.Equal(before, after) {
		t.Fatal("structured configuration mutated the process environment")
	}
}

func TestR1StructuredTLSAgainstPostgreSQL(t *testing.T) {
	t.Setenv("PGSERVICE", "")
	port, err := strconv.ParseUint(os.Getenv("YBF_V1_TEST_PORT"), 10, 16)
	if err != nil || port == 0 {
		t.Skip("run with the isolated PostgreSQL TLS fixture")
	}
	p, err := os.ReadFile(os.Getenv("YBF_V1_TEST_LOGIN_FILE"))
	if err != nil || len(p) == 0 {
		t.Fatal("load isolated login fixture")
	}
	defer clear(p)
	base := Config{Host: "127.0.0.1", Port: uint16(port), Database: "postgres", Username: "v1_app",
		Password: string(p), CAFile: os.Getenv("YBF_V1_TEST_CA_FILE"), MaxConnections: 2, ConnectTimeout: 3 * time.Second}
	other := os.Getenv("YBF_V1_TEST_OTHER_CA_FILE")
	if base.CAFile == "" || other == "" {
		t.Fatal("missing TLS fixture roots")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("PGSSLROOTCERT", "")
	bad := filepath.Join(t.TempDir(), "invalid.pem")
	r1InvalidRoot(t, bad)
	missing := filepath.Join(t.TempDir(), "missing.pem")
	for _, tc := range []struct {
		name, ambient  string
		home, combined bool
	}{
		{"baseline", "", false, false}, {"invalid_environment_root", bad, false, false},
		{"missing_environment_root", missing, false, false}, {"invalid_home_root", "", true, false},
		{"alternate_environment_root", other, false, false}, {"combined_tls_environment", bad, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PGSSLROOTCERT", tc.ambient)
			if tc.home {
				home := t.TempDir()
				t.Setenv("HOME", home)
				r1InvalidRoot(t, filepath.Join(home, ".postgresql", "root.crt"))
			}
			if tc.combined {
				t.Setenv("PGSSLMODE", "disable")
				t.Setenv("PGSSLNEGOTIATION", "direct")
				t.Setenv("PGSSLCERT", missing)
				t.Setenv("PGSSLKEY", missing)
			}
			pool, err := OpenConfigured(t.Context(), base)
			if err != nil {
				t.Fatal("explicit verified TLS failed to connect")
			}
			defer pool.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var encrypted bool
			var value int
			err = pool.QueryRow(ctx, "select ssl, 1 from pg_stat_ssl where pid=pg_backend_pid()").Scan(&encrypted, &value)
			if err != nil || !encrypted || value != 1 {
				t.Fatal("server query did not prove verified TLS transport")
			}
		})
	}
	t.Run("explicit_loopback_plaintext", func(t *testing.T) {
		c := base
		c.CAFile, c.SSLMode, c.AllowLoopbackPlaintext = "", "disable", true
		pool, err := OpenConfigured(t.Context(), c)
		if err != nil {
			t.Fatal("explicit loopback plaintext failed")
		}
		defer pool.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		var encrypted bool
		if err := pool.QueryRow(ctx, "select ssl from pg_stat_ssl where pid=pg_backend_pid()").Scan(&encrypted); err != nil || encrypted {
			t.Fatal("explicit loopback plaintext policy changed")
		}
	})
	t.Run("legacy_open_keeps_pgx_defaults", func(t *testing.T) {
		t.Setenv("PGAPPNAME", "legacy_test_fixture")
		u := url.URL{Scheme: "postgres", User: url.UserPassword(base.Username, base.Password),
			Host: "127.0.0.1:" + strconv.Itoa(int(base.Port)), Path: "/postgres", RawQuery: "sslmode=disable"}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		pool, err := Open(ctx, u.String(), 1)
		if err != nil {
			t.Fatal("legacy Open failed on explicit loopback DSN")
		}
		defer pool.Close()
		var application string
		if err := pool.QueryRow(ctx, "select current_setting('application_name')").Scan(&application); err != nil || application != "legacy_test_fixture" {
			t.Fatal("legacy Open did not preserve pgx defaults")
		}
	})
	t.Run("negative_controls_no_plaintext_fallback", func(t *testing.T) {
		for _, tc := range []struct {
			ca   string
			want error
		}{
			{other, ErrConnect}, {"", ErrConnect}, {bad, ErrConfig}, {missing, ErrConfig},
		} {
			c := base
			c.CAFile = tc.ca
			if pool, err := OpenConfigured(t.Context(), c); pool != nil || err != tc.want {
				if pool != nil {
					pool.Close()
				}
				t.Fatal("TLS failure produced a connection or an unsanitized error")
			}
		}
		c := base
		c.Host = "mismatch.invalid"
		cfg, err := configured(c)
		if err != nil {
			t.Fatal("could not configure hostname control")
		}
		cfg.ConnConfig.LookupFunc = func(context.Context, string) ([]string, error) {
			return []string{"127.0.0.1"}, nil
		}
		pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
		if err != nil {
			t.Fatal("could not build hostname control pool")
		}
		defer pool.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		var hostname x509.HostnameError
		if err := pool.Ping(ctx); !errors.As(err, &hostname) || len(cfg.ConnConfig.Fallbacks) != 0 {
			t.Fatal("expected verified hostname rejection without plaintext fallback")
		}
	})
}
