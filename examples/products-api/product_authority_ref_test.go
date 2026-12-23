package products

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

func testProductIncarnation(t *testing.T, dsn string, admin *sql.DB) {
	t.Helper()
	ctx := t.Context()
	_, err := admin.ExecContext(ctx, "INSERT INTO products (tenant_id,id,name,amount,currency) VALUES (10,7,'original',1.25,'PEN')")
	if err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DELETE FROM products WHERE tenant_id=10 AND id=7")
	var old string
	if err := admin.QueryRowContext(ctx, "SELECT authority_ref::text FROM products WHERE tenant_id=10 AND id=7").Scan(&old); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "UPDATE products SET authority_ref=gen_random_uuid() WHERE tenant_id=10 AND id=7"); err == nil {
		t.Fatal("authority reference could be mutated")
	}
	var processed atomic.Bool
	var observed atomic.Value
	url := startProductsService(t, func(ctx context.Context, listener net.Listener) error {
		return ServeProductReadPilot(ctx, listener, dsn, 4, func(_ context.Context, _ string) (tenant.Scope, ProductReadDecision, error) {
			return tenant.Scope{TenantID: 10, CallerID: "fixture"}, func(c context.Context, ref string) (bool, error) {
				observed.Store(ref)
				if ref != old {
					return false, nil
				}
				if processed.CompareAndSwap(false, true) {
					tx, err := admin.BeginTx(c, nil)
					if err != nil {
						return false, err
					}
					defer tx.Rollback()
					if _, err := tx.ExecContext(c, "DELETE FROM products WHERE tenant_id=10 AND id=7"); err != nil {
						return false, err
					}
					var newRef string
					if err := tx.QueryRowContext(c, `INSERT INTO products (tenant_id,id,name,amount,currency,authority_ref)
						VALUES (10,7,'replacement-private-data',1.25,'PEN',$1::uuid) RETURNING authority_ref::text`, old).Scan(&newRef); err != nil {
						return false, err
					}
					if newRef == old {
						return false, errors.New("insert allowed caller-supplied old reference")
					}
					if err := tx.Commit(); err != nil {
						return false, err
					}
				}
				return true, nil
			}, nil
		})
	})
	for range 2 {
		body := productsRequest(t, url, "trusted", "GET", "/products/7", "", 403)
		if strings.Contains(body, "replacement-private-data") {
			t.Fatal("replacement data leaked")
		}
	}
	if newRef := observed.Load(); newRef == nil || newRef == old {
		t.Fatalf("expected freshly resolved replacement ref, got %v", newRef)
	}
}
