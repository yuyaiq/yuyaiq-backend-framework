// This sandbox-only Products policy enforcement point trusts the native worker
// TLS peer and delegates every exact read decision to IAM over its service API.
package products

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalog"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/catalogpg"
)

const (
	SandboxReposicionProductPath = "/sandbox/products/reposicion/{id}"
	reposicionIAMURL             = "https://iam.sandbox.invalid/sandbox/iam/reposicion/products-read"
)

type SandboxReposicionConfig struct {
	Environment                      string
	IAMTenant, WorkerIdentity        string
	ProductsTenant                   int64
	WorkerSPKI                       [sha256.Size]byte
	WorkerRoots, IAMRoots            *x509.CertPool
	ProductsServer, ProductsAttester tls.Certificate
	// Optional sandbox name resolver. A dial is accepted only to loopback;
	// TLS still verifies the real hostname, normal SNI and the assigned CA.
	IAMDial func(context.Context, string, string) (net.Conn, error)
}

// ServeReposicionSandbox runs the dedicated Products listener, never mounted
// by the normal reference binary. The DSN is strictly the Products database.
func ServeReposicionSandbox(ctx context.Context, listener net.Listener, dsn string, cfg SandboxReposicionConfig) error {
	defer listener.Close()
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() || cfg.Environment != "sandbox" || cfg.ProductsTenant <= 0 ||
		!sandboxUUID(cfg.IAMTenant) || !sandboxUUID(cfg.WorkerIdentity) || cfg.WorkerSPKI == [32]byte{} ||
		cfg.WorkerRoots == nil || cfg.IAMRoots == nil || !configuredCert(cfg.ProductsServer) || !configuredCert(cfg.ProductsAttester) {
		return errors.New("invalid sandbox Reposicion Products profile")
	}
	roots := cfg.WorkerRoots.Clone()
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: cfg.IAMRoots.Clone(), Certificates: []tls.Certificate{cfg.ProductsAttester}},
		TLSHandshakeTimeout: time.Second, IdleConnTimeout: 10 * time.Second, MaxIdleConns: 4, MaxIdleConnsPerHost: 4,
		ResponseHeaderTimeout: 3 * time.Second, MaxResponseHeaderBytes: 4096,
	}
	dial := cfg.IAMDial
	if dial == nil {
		d := &net.Dialer{Timeout: time.Second}
		dial = d.DialContext
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "iam.sandbox.invalid:443" {
			return nil, errors.New("invalid sandbox authority name")
		}
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		peer, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !peer.IP.IsLoopback() {
			_ = conn.Close()
			return nil, errors.New("sandbox IAM must resolve to loopback")
		}
		return conn, nil
	}
	client := &http.Client{Transport: transport, Timeout: 3500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots.Clone(), Certificates: []tls.Certificate{cfg.ProductsServer}, SessionTicketsDisabled: true}
	return serveProducts(ctx, tls.NewListener(listener, tlsCfg), dsn, 4, func(pool *pgxpool.Pool) (http.Handler, error) {
		store := catalogpg.New(pool)
		mux := http.NewServeMux()
		mux.HandleFunc("GET "+SandboxReposicionProductPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			reject := func(status int, code string) {
				problem.Write(w, status, code, http.StatusText(status), httpx.CorrelationID(r.Context()))
			}
			if r.Method != "GET" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path || r.ContentLength != 0 ||
				len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Forwarded-Client-Cert")) != 0 {
				reject(400, "INVALID_WORKLOAD_REQUEST")
				return
			}
			pin, ok := workerPeer(r, roots, cfg.WorkerSPKI, cfg.IAMTenant)
			if !ok {
				reject(403, "WORKLOAD_NOT_AUTHENTICATED")
				return
			}
			raw := r.PathValue("id")
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 || strconv.FormatInt(id, 10) != raw {
				reject(400, "INVALID_PRODUCT_ID")
				return
			}
			scope := tenant.WithTrustedScope(r.Context(), tenant.Scope{TenantID: cfg.ProductsTenant, CallerID: cfg.WorkerIdentity})
			ref, err := store.ResolveProductReference(scope, id)
			if errors.Is(err, catalog.ErrNotFound) {
				reject(403, "PRODUCT_DENIED")
				return
			}
			if err != nil {
				reject(503, "PRODUCT_UNAVAILABLE")
				return
			}
			status := reposicionDecision(scope, client, ref, pin)
			if status != 204 {
				if status == 403 {
					reject(403, "PRODUCT_DENIED")
				} else {
					reject(503, "AUTHORITY_UNAVAILABLE")
				}
				return
			}
			p, err := store.GetProductAtReference(scope, id, ref)
			if errors.Is(err, catalog.ErrNotFound) {
				reject(403, "PRODUCT_DENIED")
				return
			}
			if err != nil || scope.Err() != nil {
				reject(503, "PRODUCT_UNAVAILABLE")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_ = json.NewEncoder(w).Encode(productResponse(p))
		})
		return httpx.RequestScope(4500*time.Millisecond, mux), nil
	})
}

func configuredCert(cert tls.Certificate) bool {
	return len(cert.Certificate) > 0 && cert.PrivateKey != nil
}

func sandboxUUID(s string) bool {
	var u pgtype.UUID
	return u.Scan(s) == nil && u.Valid && u.Bytes != [16]byte{} && u.String() == s
}

func workerPeer(r *http.Request, roots *x509.CertPool, expected [sha256.Size]byte, tenantID string) ([sha256.Size]byte, bool) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume ||
		len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return [32]byte{}, false
	}
	leaf := r.TLS.PeerCertificates[0]
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if leaf.IsCA || subtle.ConstantTimeCompare(digest[:], expected[:]) != 1 || len(leaf.URIs) != 1 ||
		leaf.URIs[0].String() != "spiffe://yuyaiq.sandbox/tenant/"+tenantID+"/workload/reposicion" {
		return [32]byte{}, false
	}
	intermediates := x509.NewCertPool()
	for _, c := range r.TLS.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return digest, err == nil
}

func reposicionDecision(ctx context.Context, client *http.Client, ref string, pin [sha256.Size]byte) int {
	if !sandboxUUID(ref) || pin == [sha256.Size]byte{} {
		return 503
	}
	payload, _ := json.Marshal(struct {
		ResourceRef string `json:"resourceRef"`
		PeerSPKI    string `json:"peerSPKI"`
	}{ref, hex.EncodeToString(pin[:])})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, reposicionIAMURL, bytes.NewReader(payload))
	if err != nil {
		return 503
	}
	request.Header.Set("Content-Type", "application/json")
	res, err := client.Do(request)
	if err != nil {
		return 503
	}
	defer res.Body.Close()
	if res.StatusCode == 403 {
		return 403
	}
	if res.StatusCode != 204 || res.ContentLength > 0 || ctx.Err() != nil {
		return 503
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1))
	if err != nil || len(body) != 0 {
		return 503
	}
	return 204
}
