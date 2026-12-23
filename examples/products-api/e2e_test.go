package products

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/migrations"
)

func TestProductsE2E(t *testing.T) {
	ddl, runtime, fixture := os.Getenv("YBF_E2E_MIGRATOR_DSN"), os.Getenv("YBF_E2E_RUNTIME_DSN"), os.Getenv("YBF_E2E_ADMIN_DSN")
	if ddl == "" || runtime == "" || fixture == "" {
		t.Skip("requires a disposable database, migration role and ybf_runtime login")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	admin, err := sql.Open("pgx", fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	exec := func(query string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	migrationDB, err := sql.Open("pgx", ddl)
	if err != nil {
		t.Fatal(err)
	}
	defer migrationDB.Close()
	provider, err := goose.NewProvider(goose.DialectPostgres, migrationDB, os.DirFS("migrations"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := provider.DownTo(cleanup, 0); err != nil {
			t.Error(err)
		}
	}()
	start := make(chan struct{})
	jobs := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			jobs <- migrations.Migrate(ctx, ddl)
		}()
	}
	close(start)
	for range 2 {
		if err := <-jobs; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provider.DownTo(ctx, 1); err != nil {
		t.Fatal(err)
	}
	exec(`CREATE FUNCTION ybf_e2e_fail_migration() RETURNS event_trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands() WHERE object_identity = 'public.inventory_transfers') THEN
        RAISE EXCEPTION 'fixture DDL failure';
    END IF;
END $$;
CREATE EVENT TRIGGER ybf_e2e_fail_migration ON ddl_command_end WHEN TAG IN ('CREATE TABLE')
EXECUTE FUNCTION ybf_e2e_fail_migration();`)
	failedMigration := migrations.Migrate(ctx, ddl)
	exec("DROP EVENT TRIGGER ybf_e2e_fail_migration; DROP FUNCTION ybf_e2e_fail_migration();")
	var rolledBack bool
	err = admin.QueryRowContext(ctx, "SELECT to_regclass('public.inventory') IS NULL").Scan(&rolledBack)
	if err != nil || !rolledBack || failedMigration == nil || !strings.Contains(failedMigration.Error(), "fixture DDL failure") {
		t.Fatalf("migration rollback=%v, query=%v, migration=%v", rolledBack, err, failedMigration)
	}
	if _, err := provider.UpTo(ctx, 2); err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO products (tenant_id,id,name,amount,currency) VALUES (10,99,'v2 already present',1.00,'PEN')")
	if err := migrations.Migrate(ctx, ddl); err != nil {
		t.Fatal(err)
	}
	var valid bool
	if err := admin.QueryRowContext(ctx, "SELECT authority_ref IS NOT NULL AND authority_ref <> '00000000-0000-0000-0000-000000000000' FROM products WHERE tenant_id=10 AND id=99").Scan(&valid); err != nil || !valid {
		t.Fatalf("existing row backfill: %v, %v", valid, err)
	}
	exec("DELETE FROM products WHERE tenant_id=10 AND id=99")
	exec("UPDATE goose_db_version SET version_id=999 WHERE version_id=1")
	drift := migrations.Migrate(ctx, ddl)
	exec("UPDATE goose_db_version SET version_id=1 WHERE version_id=999")
	if drift == nil || !strings.Contains(drift.Error(), "history drift") {
		t.Fatalf("history drift: %v", drift)
	}
	exec("ALTER FUNCTION public.assign_product_authority_ref() SET search_path = public")
	drift = migrations.Migrate(ctx, ddl)
	exec("ALTER FUNCTION public.assign_product_authority_ref() SET search_path = pg_catalog")
	if drift == nil || !strings.Contains(drift.Error(), "schema drift") {
		t.Fatalf("authority trigger function schema drift: %v", drift)
	}
	exec("ALTER TABLE inventory NO FORCE ROW LEVEL SECURITY")
	drift = migrations.Migrate(ctx, ddl)
	exec("ALTER TABLE inventory FORCE ROW LEVEL SECURITY")
	if drift == nil || !strings.Contains(drift.Error(), "schema drift") {
		t.Fatalf("schema drift: %v", drift)
	}
	exec(`GRANT SELECT, INSERT, UPDATE, DELETE ON products TO ybf_runtime;
GRANT SELECT, UPDATE ON inventory TO ybf_runtime;
GRANT SELECT, INSERT ON inventory_transfers, inventory_movements TO ybf_runtime;`)
	exec(`INSERT INTO products VALUES (10,1,'A',1.25,'PEN'), (20,1,'B',2.50,'PEN');
INSERT INTO inventory VALUES (10,1,1,100), (10,1,2,0), (20,1,1,500), (20,1,2,0);`)

	if err := admin.QueryRowContext(ctx, "SELECT count(DISTINCT authority_ref) = 2 FROM products WHERE id=1").Scan(&valid); err != nil || !valid {
		t.Fatalf("tenant-local IDs must not share an authority UUID: %v, %v", valid, err)
	}

	t.Run("external product read authority", func(t *testing.T) { testProductReadPilot(t, runtime) })
	t.Run("same tenant and ID cannot substitute a replacement for the authorized object", func(t *testing.T) {
		testProductIncarnation(t, runtime, admin)
	})

	authorize := func(_ context.Context, operation, bearer string) (tenant.Scope, error) {
		if operation == "" {
			return tenant.Scope{}, ErrForbidden
		}
		switch bearer {
		case "alpha":
			return tenant.Scope{TenantID: 10, CallerID: "a"}, nil
		case "alpha-other":
			return tenant.Scope{TenantID: 10, CallerID: "b"}, nil
		case "beta":
			return tenant.Scope{TenantID: 20, CallerID: "a"}, nil
		default:
			return tenant.Scope{}, ErrForbidden
		}
	}
	bad, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := Serve(ctx, bad, ddl, 1, authorize); err == nil || !strings.Contains(err.Error(), "restricted runtime role") {
		t.Fatalf("DDL role accepted: %v", err)
	}

	base := startProducts(t, runtime, authorize)
	t.Run("service communication generated client", func(t *testing.T) { verifyServiceCommunication(t, base) })
	request := func(token, method, path, body string, status int) string {
		t.Helper()
		return productsRequest(t, base, token, method, path, body, status)
	}
	request("", "POST", "/products", "{", 401)
	request("denied", "POST", "/products", "{", 403)
	request("alpha", "POST", "/products", `{"id":2,"id":3}`, 400)
	request("alpha", "POST", "/products", strings.Repeat(" ", 65537), 413)
	request("alpha", "POST", "/products", `{"id":2,"name":"new","amount":"1.20","currency":"PEN","tenantId":20}`, 400)
	request("alpha", "POST", "/products", `{"id":2,"name":"new","amount":"1.20","currency":"PEN"}`, 201)
	request("alpha", "POST", "/products", `{"id":2,"name":"new","amount":"1.20","currency":"PEN"}`, 409)
	request("beta", "PATCH", "/products/2", `{"name":"other"}`, 404)
	request("alpha", "PATCH", "/products/2", `{"name":null}`, 400)
	updated := request("alpha", "PATCH", "/products/2", `{"amount":"9007199254740993.01"}`, 200)
	if !strings.Contains(updated, `"amount":"9007199254740993.01"`) {
		t.Fatalf("exact amount lost: %s", updated)
	}
	request("alpha", "DELETE", "/products/2", "", 204)
	request("alpha", "GET", "/products/2", "", 404)
	request("alpha", "DELETE", "/products/1", "", 409)

	t.Run("canceled lock wait", func(t *testing.T) {
		blocker, err := admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		if _, err := blocker.ExecContext(ctx, "SELECT id FROM products WHERE tenant_id=10 AND id=1 FOR UPDATE"); err != nil {
			t.Fatal(err)
		}
		requestCtx, abort := context.WithCancel(t.Context())
		defer abort()
		req, err := http.NewRequestWithContext(requestCtx, "PATCH", base+"/products/1", strings.NewReader(`{"name":"canceled"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/merge-patch+json")
		req.Header.Set("Authorization", "Bearer alpha")
		done := make(chan error, 1)
		go func() {
			res, err := http.DefaultClient.Do(req)
			if err == nil {
				res.Body.Close()
			}
			done <- err
		}()
		waiting := func() bool {
			t.Helper()
			var locked bool
			err := admin.QueryRowContext(ctx, `SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
				AND usename='ybf_runtime' AND wait_event_type='Lock' AND query LIKE '%UPDATE products%')`).Scan(&locked)
			if err != nil {
				t.Fatal(err)
			}
			return locked
		}
		deadline := time.Now().Add(time.Second)
		for !waiting() {
			if time.Now().After(deadline) {
				t.Fatal("request did not reach a database lock")
			}
			time.Sleep(10 * time.Millisecond)
		}
		abort()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("client cancellation: %v", err)
		}
		deadline = time.Now().Add(time.Second)
		for waiting() {
			if time.Now().After(deadline) {
				t.Fatal("database lock wait survived HTTP cancellation")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
		got := productsRequest(t, base, "alpha", "GET", "/products/1", "", 200)
		if !strings.Contains(got, `"name":"A"`) {
			t.Fatalf("canceled update persisted: %s", got)
		}
	})

	const transfer = `{"productId":1,"sourceId":1,"destinationId":2,"quantity":7}`
	const path = "/inventory/transfers/"
	t.Run("concurrent replay", func(t *testing.T) {
		for range 6 {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				productsRequest(t, base, "alpha", "PUT", path+"shared", transfer, 200)
			})
		}
	})
	request("alpha", "GET", path+"shared", "", 200)
	request("alpha-other", "GET", path+"shared", "", 404)
	request("beta", "GET", path+"shared", "", 404)
	request("alpha", "PUT", path+"shared", strings.ReplaceAll(transfer, "7", "8"), 409)
	request("alpha", "PUT", path+"no-stock", strings.ReplaceAll(transfer, "7", "800"), 409)
	request("alpha", "GET", path+"no-stock", "", 404)

	for _, afterCommit := range []bool{false, true} {
		t.Run(fmt.Sprintf("commit executed=%t", afterCommit), func(t *testing.T) {
			faultDSN, cut := commitFaultDSN(t, runtime, afterCommit)
			faultBase := startProducts(t, faultDSN, authorize)
			url := path + fmt.Sprintf("fault-%t", afterCommit)
			result := productsRequest(t, faultBase, "alpha", "PUT", url, transfer, 503)
			if !cut.Load() || !strings.Contains(result, "COMMIT_UNKNOWN") {
				t.Fatalf("uncertain commit: cut=%v result=%s", cut.Load(), result)
			}
			status := 404
			if afterCommit {
				status = 200
			}
			productsRequest(t, base, "alpha", "GET", url, "", status)
			productsRequest(t, base, "alpha", "PUT", url, transfer, 200)
			productsRequest(t, base, "alpha", "GET", url, "", 200)
		})
	}
	var source, destination, foreign, receipts, movements, delta int64
	err = admin.QueryRowContext(ctx, `SELECT
	(SELECT quantity FROM inventory WHERE tenant_id=10 AND location_id=1),
	(SELECT quantity FROM inventory WHERE tenant_id=10 AND location_id=2),
	(SELECT quantity FROM inventory WHERE tenant_id=20 AND location_id=1),
	(SELECT count(*) FROM inventory_transfers),
	(SELECT count(*) FROM inventory_movements),
	(SELECT sum(delta) FROM inventory_movements)`).Scan(&source, &destination, &foreign, &receipts, &movements, &delta)
	if err != nil || source != 79 || destination != 21 || foreign != 500 || receipts != 3 || movements != 6 || delta != 0 {
		t.Fatalf("source=%d destination=%d foreign=%d receipts=%d movements=%d delta=%d err=%v",
			source, destination, foreign, receipts, movements, delta, err)
	}
}

func startProducts(t *testing.T, dsn string, authorize Authorize) string {
	t.Helper()
	logger, err := observe.NewLogger(io.Discard, observe.LogConfig{Service: "products", Level: slog.LevelInfo})
	if err != nil {
		t.Fatal(err)
	}
	return startProductsService(t, func(ctx context.Context, listener net.Listener) error {
		return serveProducts(ctx, listener, dsn, 4, func(pool *pgxpool.Pool) (http.Handler, error) {
			return HandlerObserved(pool, authorize, observe.HTTPConfig{Logger: logger})
		})
	})
}

func startProductsService(t *testing.T, start func(context.Context, net.Listener) error) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- start(ctx, listener)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	base := "http://" + listener.Addr().String()
	deadline := time.Now().Add(5 * time.Second)
	client := &http.Client{Timeout: 200 * time.Millisecond}
	defer client.CloseIdleConnections()
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("service did not start: %v", err)
		default:
		}
		res, err := client.Get(base + "/health/ready")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 204 {
				return base + "/v1"
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("service readiness timeout")
	return ""
}

func productsRequest(t *testing.T, base, token, method, path, body string, status int) string {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	request.Header.Set("X-Tenant-ID", "20")
	request.Header.Set("Content-Type", "application/json")
	if method == "PATCH" {
		request.Header.Set("Content-Type", "application/merge-patch+json")
	}
	client := http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	result, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != status {
		t.Fatalf("%s %s: status=%d want=%d response=%s err=%v", method, path, response.StatusCode, status, result, err)
	}
	return string(result)
}
