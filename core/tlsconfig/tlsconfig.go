// Package tlsconfig builds native TLS and mutual TLS configurations. A
// verified peer certificate authenticates a connection; it does not authorize
// any application operation.
package tlsconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	defaultHandshakeTimeout = 5 * time.Second
	maxPEMBytes             = 1 << 20
)

var (
	ErrTLSVersion      = errors.New("TLS minimum version must be TLS 1.3 or explicitly TLS 1.2")
	ErrCertificatePair = errors.New("TLS certificate and key are missing, invalid, mismatched, or unusable")
	ErrTrustBundle     = errors.New("TLS CA bundle is empty, invalid, or unreadable")
	ErrServerName      = errors.New("TLS server name must be a DNS name or IP address")
	ErrClientIdentity  = errors.New("TLS client DNS SAN identity configuration or peer identity is invalid")
	ErrHandshakeBound  = errors.New("TLS handshake timeout must be between zero and one minute")
	ErrListener        = errors.New("TLS listener requires a network listener")
)

// CertificateFiles names deployment-managed PEM files. TLS files are read at
// startup; this package does not watch or reload files.
type CertificateFiles struct {
	CertFile string
	KeyFile  string
}

type ServerConfig struct {
	CertificateFiles
	// ClientCAFile enables required client authentication. It never uses
	// system trust roots for inbound client identities.
	ClientCAFile string
	// ClientDNSNames optionally narrows client authentication to exact DNS
	// SANs after normal chain and ClientAuth EKU verification. It grants no
	// application permissions. DNS names are case-insensitive; no wildcards.
	ClientDNSNames []string
	// MinVersion defaults to TLS 1.3. Select tls.VersionTLS12 explicitly
	// only for a legacy peer; even then allow modern ECDHE+AEAD suites only.
	MinVersion uint16
}

type ClientConfig struct {
	CertificateFiles // optional for ordinary HTTPS; both required for mTLS
	// RootCAFile replaces system trust for private deployments, when set.
	RootCAFile string
	// ServerName overrides the transport's URL-host verification and SNI.
	// Leave empty for per-request HTTPS hostname validation.
	ServerName string
	MinVersion uint16
	// HandshakeTimeout is the bounded HTTPS client's TLS handshake limit;
	// zero uses five seconds. It is applied by Transport, not tls.Config.
	HandshakeTimeout time.Duration
}

// Server loads a server configuration with native certificate-chain validation
// and, when configured, required mutual TLS.
func Server(cfg ServerConfig) (*tls.Config, error) {
	settings, err := tlsBase(cfg.MinVersion)
	if err != nil {
		return nil, err
	}
	pair, err := loadPair(cfg.CertificateFiles, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	settings.Certificates = []tls.Certificate{pair}
	if cfg.ClientCAFile == "" {
		if len(cfg.ClientDNSNames) > 0 {
			return nil, ErrClientIdentity
		}
		return settings, nil
	}
	cas, err := loadCAs(cfg.ClientCAFile)
	if err != nil {
		return nil, err
	}
	settings.ClientCAs, settings.ClientAuth = cas, tls.RequireAndVerifyClientCert
	if len(cfg.ClientDNSNames) == 0 {
		return settings, nil
	}
	names := make(map[string]struct{}, len(cfg.ClientDNSNames))
	for _, value := range cfg.ClientDNSNames {
		name, ok := dnsName(value)
		if !ok {
			return nil, ErrClientIdentity
		}
		// A DNS SAN is not an IP SAN. Avoid configuring a numeric IP here.
		if _, err := netip.ParseAddr(name); err == nil {
			return nil, ErrClientIdentity
		}
		names[name] = struct{}{}
	}
	settings.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
			return ErrClientIdentity
		}
		for _, san := range cs.PeerCertificates[0].DNSNames {
			if name, ok := dnsName(san); ok {
				if _, allowed := names[name]; allowed {
					return nil
				}
			}
		}
		return ErrClientIdentity
	}
	return settings, nil
}

// Client creates a TLS client configuration with full standard chain, EKU,
// and hostname verification. It never bypasses verification.
func Client(cfg ClientConfig) (*tls.Config, error) {
	settings, err := tlsBase(cfg.MinVersion)
	if err != nil {
		return nil, err
	}
	if _, err := handshakeBound(cfg.HandshakeTimeout); err != nil {
		return nil, err
	}
	if cfg.ServerName != "" {
		if addr, err := netip.ParseAddr(cfg.ServerName); err == nil && addr.Zone() == "" {
			settings.ServerName = addr.String()
		} else {
			name, ok := dnsName(cfg.ServerName)
			if !ok {
				return nil, ErrServerName
			}
			settings.ServerName = name
		}
	}
	if cfg.RootCAFile != "" {
		rootCAs, err := loadCAs(cfg.RootCAFile)
		if err != nil {
			return nil, err
		}
		settings.RootCAs = rootCAs
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		pair, err := loadPair(cfg.CertificateFiles, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, err
		}
		settings.Certificates = []tls.Certificate{pair}
	}
	return settings, nil
}

// Listener returns a standard tls.Listener, suitable for Foundation's
// ServeHTTP. On error the caller still owns l. net/http applies the minimum
// positive ReadHeaderTimeout, ReadTimeout and WriteTimeout to the handshake;
// keep the Foundation server bounds enabled and retain request cancellation.
func Listener(l net.Listener, cfg ServerConfig) (net.Listener, error) {
	if l == nil {
		return nil, ErrListener
	}
	settings, err := Server(cfg)
	if err != nil {
		return nil, err
	}
	return tls.NewListener(l, settings), nil
}

// Transport creates an explicit, direct HTTP transport. It applies TLS
// settings to HTTPS only; callers requiring TLS must use HTTPS endpoints.
// No environment proxy or global transport is required. Call CloseIdleConnections
// to release idle resources when the transport is no longer needed.
func Transport(cfg ClientConfig) (*http.Transport, error) {
	settings, err := Client(cfg)
	if err != nil {
		return nil, err
	}
	timeout, _ := handshakeBound(cfg.HandshakeTimeout)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		TLSClientConfig:       settings,
		TLSHandshakeTimeout:   timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}, nil
}

func handshakeBound(d time.Duration) (time.Duration, error) {
	switch {
	case d == 0:
		return defaultHandshakeTimeout, nil
	case d < 0 || d > time.Minute:
		return 0, ErrHandshakeBound
	default:
		return d, nil
	}
}

func tlsBase(minimum uint16) (*tls.Config, error) {
	if minimum == 0 {
		minimum = tls.VersionTLS13
	}
	switch minimum {
	case tls.VersionTLS13:
		return &tls.Config{MinVersion: minimum}, nil
	case tls.VersionTLS12:
		return &tls.Config{MinVersion: minimum, CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		}}, nil
	default:
		return nil, ErrTLSVersion
	}
}

func loadPair(files CertificateFiles, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	if files.CertFile == "" || files.KeyFile == "" {
		return tls.Certificate{}, ErrCertificatePair
	}
	certificate, err := readPEM(files.CertFile)
	if err != nil {
		return tls.Certificate{}, ErrCertificatePair
	}
	key, err := readPEM(files.KeyFile)
	if err != nil {
		return tls.Certificate{}, ErrCertificatePair
	}
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || len(pair.Certificate) == 0 {
		return tls.Certificate{}, ErrCertificatePair
	}
	now := time.Now()
	for i, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return tls.Certificate{}, ErrCertificatePair
		}
		if i == 0 {
			if cert.IsCA || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
				!allowsEKU(cert, usage) {
				return tls.Certificate{}, ErrCertificatePair
			}
			if usage == x509.ExtKeyUsageServerAuth && len(cert.DNSNames)+len(cert.IPAddresses) == 0 {
				return tls.Certificate{}, ErrCertificatePair
			}
			pair.Leaf = cert
		} else if !cert.IsCA {
			return tls.Certificate{}, ErrCertificatePair
		}
	}
	return pair, nil
}

func allowsEKU(cert *x509.Certificate, want x509.ExtKeyUsage) bool {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return true // No EKU restriction per X.509.
	}
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageAny || eku == want {
			return true
		}
	}
	return false
}

func loadCAs(file string) (*x509.CertPool, error) {
	bundle, err := readPEM(file)
	if err != nil {
		return nil, ErrTrustBundle
	}
	pool := x509.NewCertPool()
	count := 0
	begin, end := []byte("-----BEGIN CERTIFICATE-----"), []byte("-----END CERTIFICATE-----")
	for bundle = bytes.TrimSpace(bundle); len(bundle) > 0; bundle = bytes.TrimSpace(bundle) {
		endAt := bytes.Index(bundle, end)
		if !bytes.HasPrefix(bundle, begin) || endAt < len(begin) ||
			bytes.Contains(bundle[len(begin):endAt], []byte("-----BEGIN ")) {
			return nil, ErrTrustBundle
		}
		endAt += len(end)
		block, rest := pem.Decode(bundle[:endAt])
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
			return nil, ErrTrustBundle
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.BasicConstraintsValid || !ca.IsCA ||
			ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrTrustBundle
		}
		pool.AddCert(ca)
		count++
		bundle = bundle[endAt:]
	}
	if count == 0 {
		return nil, ErrTrustBundle
	}
	return pool, nil
}

func readPEM(file string) ([]byte, error) {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxPEMBytes {
		return nil, ErrTrustBundle
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, ErrTrustBundle
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrTrustBundle
	}
	out, err := io.ReadAll(io.LimitReader(f, maxPEMBytes+1))
	if err != nil || len(out) > maxPEMBytes {
		return nil, ErrTrustBundle
	}
	return out, nil
}

func dnsName(name string) (string, bool) {
	name = strings.TrimSuffix(name, ".")
	if len(name) == 0 || len(name) > 253 {
		return "", false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := range len(label) {
			x := label[i]
			if !(x >= 'A' && x <= 'Z' || x >= 'a' && x <= 'z' || x >= '0' && x <= '9' || x == '-') {
				return "", false
			}
		}
	}
	return strings.ToLower(name), true
}
