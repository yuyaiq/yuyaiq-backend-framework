package tlsconfig_test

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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

const (
	serviceName = "service.sandbox.test"
	workerName  = "worker.sandbox.test"
)

type issuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	der  []byte
	file string
}

type lab struct {
	root, rogue, intermediate                                    issuer
	server, client, badClientSAN, wrongClientCA                  tlsconfig.CertificateFiles
	expiredServer, expiredClient, wrongServerEKU, wrongClientEKU tlsconfig.CertificateFiles
}

func writePEM(t testing.TB, target, kind string, b []byte) {
	t.Helper()
	if err := os.WriteFile(target, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}), 0600); err != nil {
		t.Fatal(err)
	}
}

func key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	return n.Add(n, big.NewInt(1))
}

func newIssuer(t testing.TB, dir, name string, parent *issuer) issuer {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	priv := key(t)
	if parent == nil {
		parent = &issuer{cert: template, key: priv}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &priv.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, name+".pem")
	writePEM(t, file, "CERTIFICATE", der)
	return issuer{cert: cert, key: priv, der: der, file: file}
}

func newLeaf(t testing.TB, dir, file, san string, usages []x509.ExtKeyUsage, ca issuer, sendCA, expired bool) tlsconfig.CertificateFiles {
	t.Helper()
	priv := key(t)
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "synthetic-sandbox-leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
	}
	if ip := net.ParseIP(san); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else if san != "" {
		template.DNSNames = []string{san}
	}
	if expired {
		template.NotAfter = now.Add(-30 * time.Minute)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &priv.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if sendCA {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.der})...)
	}
	result := tlsconfig.CertificateFiles{CertFile: filepath.Join(dir, file+".crt"), KeyFile: filepath.Join(dir, file+".key")}
	if err := os.WriteFile(result.CertFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	writePEM(t, result.KeyFile, "PRIVATE KEY", keyDER)
	return result
}

func newLab(t testing.TB) lab {
	t.Helper()
	dir := t.TempDir()
	l := lab{}
	l.root = newIssuer(t, dir, "sandbox-root", nil)
	l.rogue = newIssuer(t, dir, "isolated-wrong-root", nil)
	l.intermediate = newIssuer(t, dir, "sandbox-intermediate", &l.root)
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	client := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	l.server = newLeaf(t, dir, "server", serviceName, server, l.intermediate, true, false)
	l.client = newLeaf(t, dir, "client", workerName, client, l.intermediate, true, false)
	l.badClientSAN = newLeaf(t, dir, "client-wrong-san", "unrelated.sandbox.test", client, l.intermediate, true, false)
	l.wrongClientCA = newLeaf(t, dir, "client-wrong-ca", workerName, client, l.rogue, false, false)
	l.expiredServer = newLeaf(t, dir, "server-expired", serviceName, server, l.root, false, true)
	l.expiredClient = newLeaf(t, dir, "client-expired", workerName, client, l.root, false, true)
	l.wrongServerEKU = newLeaf(t, dir, "server-wrong-eku", serviceName, client, l.root, false, false)
	l.wrongClientEKU = newLeaf(t, dir, "client-wrong-eku", workerName, server, l.root, false, false)
	return l
}

func loopback(t testing.TB) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

type serverRun struct {
	addr    string
	stop    context.CancelFunc
	drained <-chan struct{}
}

func runHTTP(t testing.TB, lis net.Listener, bounds foundation.HTTPConfig, h http.Handler) serverRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := foundation.ServeHTTP(ctx, bounds, lis, func(context.Context) (http.Handler, func(), error) {
			return h, nil, nil
		})
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed) {
			t.Errorf("HTTP TLS lifecycle: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Error("TLS HTTP listener did not stop")
		}
	})
	return serverRun{addr: lis.Addr().String(), stop: cancel, drained: done}
}

func runTLS(t testing.TB, cfg tlsconfig.ServerConfig, bounds foundation.HTTPConfig, h http.Handler) serverRun {
	t.Helper()
	listener, err := tlsconfig.Listener(loopback(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return runHTTP(t, listener, bounds, h)
}

func newTransport(t testing.TB, cfg tlsconfig.ClientConfig) *http.Transport {
	t.Helper()
	transport, err := tlsconfig.Transport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return transport
}

func httpGet(transport *http.Transport, addr string) (*http.Response, error) {
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	return client.Get("https://" + addr + "/test")
}

func verifyResponse(t testing.TB, res *http.Response, err error, expectedVersion uint16) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != 200 || string(body) != "sandbox" || res.TLS == nil || res.TLS.Version != expectedVersion {
		t.Fatalf("unexpected TLS response: %s, %s, %v", res.Status, body, err)
	}
}

func TestTLSAndMutualTLSWithVerifiedChainAndSAN(t *testing.T) {
	lab := newLab(t)
	for _, mutual := range []bool{false, true} {
		t.Run(fmt.Sprintf("mutual=%t", mutual), func(t *testing.T) {
			server := tlsconfig.ServerConfig{CertificateFiles: lab.server}
			client := tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName}
			if mutual {
				server.ClientCAFile = lab.root.file
				server.ClientDNSNames = []string{"WORKER.sandbox.test."}
				client.CertificateFiles = lab.client
			}
			running := runTLS(t, server, foundation.DefaultHTTP(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if (len(r.TLS.VerifiedChains) > 0) != mutual {
					t.Error("unexpected client authentication state")
				} else if mutual && len(r.TLS.VerifiedChains[0]) != 3 {
					t.Error("client intermediate chain was not verified")
				}
				_, _ = io.WriteString(w, "sandbox")
			}))
			res, err := httpGet(newTransport(t, client), running.addr)
			if err == nil && len(res.TLS.VerifiedChains[0]) != 3 {
				t.Error("server intermediate chain was not verified")
			}
			verifyResponse(t, res, err, tls.VersionTLS13)
		})
	}
}

func TestDefaultHostnameAndOperationAuthorizationAreSeparate(t *testing.T) {
	lab := newLab(t)
	serverPair := newLeaf(t, t.TempDir(), "loopback", "127.0.0.1", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, lab.root, false, false)
	srv := runTLS(t, tlsconfig.ServerConfig{
		CertificateFiles: serverPair, ClientCAFile: lab.root.file,
	}, foundation.DefaultHTTP(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			t.Error("mTLS request did not authenticate")
		}
		http.Error(w, "operator decision denied the operation", http.StatusForbidden)
	}))
	tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, CertificateFiles: lab.client})
	res, err := httpGet(tr, srv.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden || len(res.TLS.VerifiedChains) == 0 {
		t.Fatal("transport authentication must not supersede application authorization")
	}
}

func TestMutualTLSRejectsUntrustedClientsBeforeHandler(t *testing.T) {
	lab := newLab(t)
	var requests atomic.Int32
	server := runTLS(t, tlsconfig.ServerConfig{
		CertificateFiles: lab.server, ClientCAFile: lab.root.file, ClientDNSNames: []string{workerName},
	}, foundation.DefaultHTTP(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	for _, tc := range []struct {
		name string
		pair tlsconfig.CertificateFiles
	}{
		{"missing client certificate", tlsconfig.CertificateFiles{}},
		{"wrong CA", lab.wrongClientCA}, {"wrong DNS SAN", lab.badClientSAN},
		{"expired", lab.expiredClient}, {"wrong EKU", lab.wrongClientEKU},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName})
			if tc.pair.CertFile != "" {
				pair, err := tls.LoadX509KeyPair(tc.pair.CertFile, tc.pair.KeyFile)
				if err != nil {
					t.Fatal(err)
				}
				// Send the synthetic fixture even if the standard client
				// would suppress an unsuitable certificate offer.
				tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &pair, nil
				}
			}
			if res, err := httpGet(tr, server.addr); err == nil {
				res.Body.Close()
				t.Fatal("request was accepted with invalid client identity")
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("application saw %d rejected TLS peers", n)
	}
}

func TestClientRejectsInvalidServerChainNameExpiryAndEKU(t *testing.T) {
	lab := newLab(t)
	var requests atomic.Int32
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) })
	valid := runTLS(t, tlsconfig.ServerConfig{CertificateFiles: lab.server}, foundation.DefaultHTTP(), h)
	for _, tc := range []struct {
		name, addr, ca, serverName string
	}{
		{"wrong CA", valid.addr, lab.rogue.file, serviceName},
		{"wrong hostname", valid.addr, lab.root.file, "foreign.sandbox.test"},
		{"URL IP is not a certificate SAN", valid.addr, lab.root.file, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: tc.ca, ServerName: tc.serverName})
			if res, err := httpGet(tr, tc.addr); err == nil {
				res.Body.Close()
				t.Fatal("TLS unexpectedly authenticated the server")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		bad    tlsconfig.CertificateFiles
		reason x509.InvalidReason
	}{{"expired server", lab.expiredServer, x509.Expired}, {"wrong server EKU", lab.wrongServerEKU, x509.IncompatibleUsage}} {
		t.Run(tc.name, func(t *testing.T) {
			pair, err := tls.LoadX509KeyPair(tc.bad.CertFile, tc.bad.KeyFile)
			if err != nil {
				t.Fatal(err)
			}
			// The peer sends an invalid fixture without using our local
			// startup checks, so this exercises the remote chain checker.
			server := runHTTP(t, tls.NewListener(loopback(t), &tls.Config{
				Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13,
			}), foundation.DefaultHTTP(), h)
			tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName})
			res, err := httpGet(tr, server.addr)
			if err == nil {
				res.Body.Close()
				t.Fatal("TLS unexpectedly authenticated the server")
			}
			var invalid x509.CertificateInvalidError
			if !errors.As(err, &invalid) || invalid.Reason != tc.reason {
				t.Fatalf("wrong TLS rejection: %v", err)
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("application saw %d unauthenticated peer requests", n)
	}
}

func TestConfigRejectsInvalidInputsWithoutEcho(t *testing.T) {
	lab := newLab(t)
	const private = "SENSITIVE-INPUT-DO-NOT-LOG"
	bad := filepath.Join(t.TempDir(), private)
	for _, tc := range []struct {
		name string
		cfg  tlsconfig.ServerConfig
		want error
	}{
		{"missing pair", tlsconfig.ServerConfig{}, tlsconfig.ErrCertificatePair},
		{"mismatched key", tlsconfig.ServerConfig{CertificateFiles: tlsconfig.CertificateFiles{CertFile: lab.server.CertFile, KeyFile: lab.client.KeyFile}}, tlsconfig.ErrCertificatePair},
		{"invalid server EKU", tlsconfig.ServerConfig{CertificateFiles: lab.wrongServerEKU}, tlsconfig.ErrCertificatePair},
		{"expired server", tlsconfig.ServerConfig{CertificateFiles: lab.expiredServer}, tlsconfig.ErrCertificatePair},
		{"client trust file missing", tlsconfig.ServerConfig{CertificateFiles: lab.server, ClientCAFile: bad}, tlsconfig.ErrTrustBundle},
		{"non-CA as trust anchor", tlsconfig.ServerConfig{CertificateFiles: lab.server, ClientCAFile: lab.server.CertFile}, tlsconfig.ErrTrustBundle},
		{"names without client auth", tlsconfig.ServerConfig{CertificateFiles: lab.server, ClientDNSNames: []string{workerName}}, tlsconfig.ErrClientIdentity},
		{"wildcard client identity", tlsconfig.ServerConfig{CertificateFiles: lab.server, ClientCAFile: lab.root.file, ClientDNSNames: []string{"*.sandbox.test"}}, tlsconfig.ErrClientIdentity},
		{"TLS 1.1", tlsconfig.ServerConfig{CertificateFiles: lab.server, MinVersion: tls.VersionTLS11}, tlsconfig.ErrTLSVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tlsconfig.Server(tc.cfg)
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), private) {
				t.Fatalf("unsafe or incorrect error: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		cfg  tlsconfig.ClientConfig
		want error
	}{
		{"invalid client SAN", tlsconfig.ClientConfig{ServerName: "https://" + private}, tlsconfig.ErrServerName},
		{"bad client EKU", tlsconfig.ClientConfig{CertificateFiles: lab.wrongClientEKU}, tlsconfig.ErrCertificatePair},
		{"expired client", tlsconfig.ClientConfig{CertificateFiles: lab.expiredClient}, tlsconfig.ErrCertificatePair},
		{"mandatory matching pair", tlsconfig.ClientConfig{CertificateFiles: tlsconfig.CertificateFiles{CertFile: lab.client.CertFile}}, tlsconfig.ErrCertificatePair},
		{"invalid CA", tlsconfig.ClientConfig{RootCAFile: bad}, tlsconfig.ErrTrustBundle},
		{"negative handshake bound", tlsconfig.ClientConfig{HandshakeTimeout: -time.Second}, tlsconfig.ErrHandshakeBound},
		{"excessive handshake bound", tlsconfig.ClientConfig{HandshakeTimeout: time.Hour}, tlsconfig.ErrHandshakeBound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tlsconfig.Client(tc.cfg)
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), private) {
				t.Fatalf("unsafe or incorrect error: %v", err)
			}
		})
	}
}

func TestTLS12RequiresExplicitLegacyPolicy(t *testing.T) {
	lab := newLab(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "sandbox") })
	modern := runTLS(t, tlsconfig.ServerConfig{CertificateFiles: lab.server}, foundation.DefaultHTTP(), h)
	legacy := runTLS(t, tlsconfig.ServerConfig{CertificateFiles: lab.server, MinVersion: tls.VersionTLS12}, foundation.DefaultHTTP(), h)
	tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName, MinVersion: tls.VersionTLS12})
	tr.TLSClientConfig.MaxVersion = tls.VersionTLS12
	if res, err := httpGet(tr, modern.addr); err == nil {
		res.Body.Close()
		t.Fatal("a default TLS server accepted TLS 1.2")
	}
	res, err := httpGet(tr, legacy.addr)
	verifyResponse(t, res, err, tls.VersionTLS12)
}

func TestHandshakeTimeoutAndCancellation(t *testing.T) {
	t.Run("outbound", func(t *testing.T) {
		silent := loopback(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				c, err := silent.Accept()
				if err != nil {
					return
				}
				wg.Go(func() {
					defer c.Close()
					<-ctx.Done()
				})
			}
		})
		defer func() { cancel(); _ = silent.Close(); wg.Wait() }()
		tr := newTransport(t, tlsconfig.ClientConfig{HandshakeTimeout: 40 * time.Millisecond})
		_, err := httpGet(tr, silent.Addr().String())
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() || !strings.Contains(err.Error(), "TLS handshake timeout") {
			t.Fatalf("wanted transport TLS timeout, got %v", err)
		}
		tr = newTransport(t, tlsconfig.ClientConfig{HandshakeTimeout: time.Second})
		requestCtx, stopRequest := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer stopRequest()
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, "https://"+silent.Addr().String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := tr.RoundTrip(req)
		if res != nil {
			res.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("wanted request cancellation, got %v", err)
		}
	})
	t.Run("inbound", func(t *testing.T) {
		lab := newLab(t)
		cfg := foundation.DefaultHTTP()
		cfg.Server.ReadHeaderTimeout = 40 * time.Millisecond
		server := runTLS(t, tlsconfig.ServerConfig{CertificateFiles: lab.server}, cfg, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("silent peer reached application")
		}))
		c, err := net.DialTimeout("tcp", server.addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, err = io.Copy(io.Discard, c)
		if err != nil {
			t.Fatalf("server did not close the silent TLS connection within the deadline: %v", err)
		}
	})
}

func TestConcurrentTLSAndFoundationDrain(t *testing.T) {
	lab := newLab(t)
	cfg := foundation.DefaultHTTP()
	cfg.Server.ReadHeaderTimeout = 2 * time.Second
	cfg.Server.DrainTimeout = time.Second
	soak := make(chan struct{})
	entered := make(chan struct{})
	var entries atomic.Int32
	srv := runTLS(t, tlsconfig.ServerConfig{CertificateFiles: lab.server}, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(entered)
			select {
			case <-r.Context().Done():
				t.Error("Foundation canceled handler before drain")
			case <-soak:
			}
		}
		entries.Add(1)
		_, _ = io.WriteString(w, "sandbox")
	}))
	slow, err := net.DialTimeout("tcp", srv.addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	tr := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName})
	client := &http.Client{Transport: tr, Timeout: time.Second}
	var wg sync.WaitGroup
	const n = 8
	for range n {
		wg.Go(func() {
			res, err := client.Get("https://" + srv.addr + "/test")
			if err != nil {
				t.Error(err)
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		})
	}
	wg.Wait()
	if entries.Load() != n {
		t.Fatal("the incomplete handshake blocked otherwise healthy TLS requests")
	}
	_ = slow.Close()
	// A busy transport may have built speculative TLS sockets which never
	// sent any request, and net/http then holds them as StateNew. Close those
	// completed stress-test resources before measuring a live handler drain.
	tr.CloseIdleConnections()
	drainTransport := newTransport(t, tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName})
	drainTransport.DisableKeepAlives = true
	drainClient := &http.Client{Transport: drainTransport, Timeout: time.Second}
	defer func() {
		select {
		case <-soak:
		default:
			close(soak)
		}
	}()
	ready := make(chan error, 1)
	go func() {
		res, err := drainClient.Get("https://" + srv.addr + "/hold")
		if err == nil {
			defer res.Body.Close()
			body, e := io.ReadAll(res.Body)
			if e != nil || string(body) != "sandbox" {
				err = fmt.Errorf("inflight response not preserved: %s %v", body, e)
			}
		}
		ready <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("TLS drain handler did not enter")
	}
	srv.stop()
	close(soak)
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	select {
	case <-srv.drained:
	case <-time.After(2 * time.Second):
		t.Fatal("TLS listener did not drain")
	}
}

type readProbe struct {
	net.Conn
	entered chan struct{}
	once    sync.Once
}

func (r *readProbe) Read(b []byte) (int, error) {
	r.once.Do(func() { close(r.entered) })
	return r.Conn.Read(b)
}

type probeListener struct {
	net.Listener
	entered chan struct{}
}

func (l probeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &readProbe{Conn: c, entered: l.entered}, nil
}

func TestFoundationDrainBoundClosesIncompleteTLSHandshake(t *testing.T) {
	lab := newLab(t)
	handshakeEntered := make(chan struct{})
	tlsListener, err := tlsconfig.Listener(probeListener{loopback(t), handshakeEntered}, tlsconfig.ServerConfig{CertificateFiles: lab.server})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := foundation.DefaultHTTP()
	cfg.Server.ReadHeaderTimeout = 2 * time.Second
	cfg.Server.DrainTimeout = 50 * time.Millisecond
	done := make(chan error, 1)
	go func() {
		done <- foundation.ServeHTTP(ctx, cfg, tlsListener, func(context.Context) (http.Handler, func(), error) {
			return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("incomplete handshake reached handler") }), nil, nil
		})
	}()
	c, err := net.DialTimeout("tcp", tlsListener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-handshakeEntered:
	case <-time.After(time.Second):
		t.Fatal("server did not enter TLS handshake")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected Foundation forced drain when TLS handshake remains incomplete: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("incomplete handshake prevented bounded shutdown")
	}
	if err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatalf("server did not close TCP connection on drain timeout: %v", err)
	}
}

func BenchmarkTLSRoundTrip(b *testing.B) {
	lab := newLab(b)
	for _, mtls := range []bool{false, true} {
		for _, handshakes := range []bool{false, true} {
			b.Run(fmt.Sprintf("mutual=%t/handshake_each=%t", mtls, handshakes), func(b *testing.B) {
				cfg := tlsconfig.ServerConfig{CertificateFiles: lab.server}
				clientCfg := tlsconfig.ClientConfig{RootCAFile: lab.root.file, ServerName: serviceName}
				if mtls {
					cfg.ClientCAFile = lab.root.file
					cfg.ClientDNSNames = []string{workerName}
					clientCfg.CertificateFiles = lab.client
				}
				srv := runTLS(b, cfg, foundation.DefaultHTTP(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = io.WriteString(w, "sandbox")
				}))
				tr := newTransport(b, clientCfg)
				tr.DisableKeepAlives = handshakes
				client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
				url := "https://" + srv.addr + "/test"
				b.ReportAllocs()
				for b.Loop() {
					res, err := client.Get(url)
					if err != nil {
						b.Fatal(err)
					}
					_, err = io.Copy(io.Discard, res.Body)
					res.Body.Close()
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
