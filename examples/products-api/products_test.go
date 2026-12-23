package products

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/postgres"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

// Run with an empty, disposable PostgreSQL database.
func TestProductsPostgres(t *testing.T) {
	migratorDSN, readerDSN := os.Getenv("YBF_TEST_MIGRATOR_DSN"), os.Getenv("YBF_TEST_READER_DSN")
	if migratorDSN == "" || readerDSN == "" {
		t.Skip("set DSNs for disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", migratorDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		t.Fatal(err)
	}
	migrations, err := goose.NewProvider(goose.DialectPostgres, admin, os.DirFS("migrations"), goose.WithSessionLocker(locker))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.Up(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := migrations.DownTo(cleanup, 0); err != nil {
			t.Error(err)
		}
	}()
	seed, err := admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Rollback()
	// Even the table owner is subject to FORCE RLS. Seed each tenant under
	// the same transaction-local scope without granting a bypass role.
	_, err = seed.ExecContext(ctx, `GRANT SELECT ON products TO ybf_reader;
SELECT set_config('ybf.tenant_id', '10', true);
INSERT INTO products VALUES (10, 1, 'alpha', 9007199254740993.01, 'PEN'), (10, 2, 'alpha second', 3.20, 'PEN');
SELECT set_config('ybf.tenant_id', '20', true);
INSERT INTO products VALUES (20, 1, 'beta', 2.00, 'PEN');`)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Commit(); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Open(ctx, readerDSN, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	handler, err := Handler(pool, func(_ context.Context, operation, bearer string) (tenant.Scope, error) {
		if operation == "" {
			t.Error("missing operation name")
		}
		switch bearer {
		case "alpha":
			return tenant.Scope{TenantID: 10, CallerID: "a"}, nil
		case "beta":
			return tenant.Scope{TenantID: 20, CallerID: "b"}, nil
		case "blocked":
			return tenant.Scope{}, ErrForbidden
		default:
			return tenant.Scope{}, ErrUnauthenticated
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(token, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("X-Tenant-ID", "20")
		r.Header.Set("X-Correlation-ID", "integration-1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("X-Correlation-ID") != "integration-1" {
			t.Fatalf("%s %s: status %d, headers %v, body %s", token, path, w.Code, w.Header(), w.Body)
		}
		return w
	}
	request("", "/v1/products/invalid", 401)
	request("blocked", "/v1/products/invalid", 403)
	request("alpha", "/v1/products/invalid", 400)
	request("beta", "/v1/products/2", 404)
	for _, tc := range []struct{ token, name, amount string }{
		{"alpha", "alpha", "9007199254740993.01"}, {"beta", "beta", "2.00"},
	} {
		w := request(tc.token, "/v1/products/1", 200)
		var product struct{ Name, Amount string }
		if err := json.Unmarshal(w.Body.Bytes(), &product); err != nil || product.Name != tc.name || product.Amount != tc.amount {
			t.Fatalf("unexpected %s product: %s (%v)", tc.token, w.Body, err)
		}
	}
	w := request("alpha", "/v1/products?q=alpha&sort=name&limit=1", 200)
	if !strings.Contains(w.Body.String(), `"hasMore":true`) {
		t.Fatalf("unexpected page: %s", w.Body)
	}
	w = request("alpha", "/v1/products?q=%25", 200)
	if !strings.Contains(w.Body.String(), `"rows":[]`) {
		t.Fatalf("expected literal search: %s", w.Body)
	}
	var visible int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM products").Scan(&visible); err != nil || visible != 0 {
		t.Fatalf("RLS outside transaction: visible=%d, %v", visible, err)
	}

	unit := postgres.Transaction{CleanupTimeout: time.Second, Retry: true}
	attempts := 0
	err = unit.Run(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		attempts++
		if attempts == 1 {
			_, err := tx.Exec(ctx, `DO $$ BEGIN RAISE SQLSTATE '40001'; END $$`)
			return err
		}
		return tx.QueryRow(ctx, "SELECT count(*) FROM products").Scan(&visible)
	})
	if err != nil || attempts != 2 || visible != 0 {
		t.Fatalf("retry attempts=%d, visible=%d, err=%v", attempts, visible, err)
	}

	requestCtx, stopRequest := context.WithCancel(ctx)
	defer stopRequest()
	err = unit.Run(requestCtx, pool, func(ctx context.Context, tx pgx.Tx) error {
		stopRequest()
		_, err := tx.Exec(ctx, "SELECT 1")
		return err
	})
	if !errors.Is(err, context.Canceled) || errors.Is(err, postgres.ErrRollbackFailed) {
		t.Fatalf("canceled transaction: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("pool after cancellation: %v", err)
	}
}
