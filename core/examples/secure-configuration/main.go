// Command secure-configuration demonstrates fail-closed local startup.
// The credential is only checked for availability; this is not an IAM service.
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
)

func run(ctx context.Context, lookup secureconfig.Lookup) error {
	reader := secureconfig.New(lookup)
	host := "127.0.0.1"
	port := uint16(8080)
	timeout := 5 * time.Second
	addrHost := reader.String("LAB_HOST", secureconfig.StringOptions{Default: &host})
	addrPort := reader.Port("LAB_PORT", &port)
	startup := reader.Duration("LAB_STARTUP_TIMEOUT", time.Millisecond, 30*time.Second, &timeout)
	path := reader.String("LAB_CREDENTIAL_FILE", secureconfig.StringOptions{Required: true})
	if err := reader.Err(); err != nil {
		return err
	}
	cfg := foundation.DefaultHTTP()
	cfg.Addr = net.JoinHostPort(addrHost, strconv.Itoa(int(addrPort)))
	cfg.StartupTimeout = startup
	// The lab is stricter than the shared policy: never resolve even localhost.
	if _, err := netip.ParseAddr(addrHost); err != nil {
		return errors.New("LAB_HOST: invalid (expected IP literal)")
	}
	if err := secureconfig.RequireLoopbackPlaintext("LAB_HOST", cfg.Addr, secureconfig.Plaintext); err != nil {
		return err
	}
	return foundation.RunHTTP(ctx, cfg, func(context.Context) (http.Handler, func(), error) {
		data, err := secureconfig.ReadSecretFile("LAB_CREDENTIAL_FILE", path, secureconfig.FileOptions{MaxBytes: 4096})
		if err != nil {
			return nil, nil, err
		}
		// No authentication contract in this lab. Do not retain the bytes.
		clear(data)
		mux := http.NewServeMux()
		mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		return mux, nil, nil
	})
}
func main() {
	ctx, stop := foundation.ProcessContext(context.Background())
	defer stop()
	if err := run(ctx, os.LookupEnv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
