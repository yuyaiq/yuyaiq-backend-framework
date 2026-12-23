package products

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

func TestReadPilotRequiresCompleteAuthority(t *testing.T) {
	if _, err := ProductReadPilotHandler(&pgxpool.Pool{}, nil); err == nil {
		t.Fatal("accepted an absent authority")
	}
	for _, tc := range []struct {
		name   string
		scope  tenant.Scope
		check  ProductReadDecision
		err    error
		status int
	}{
		{"missing exact decision", tenant.Scope{TenantID: 10, CallerID: "test"}, nil, nil, 503},
		{"no trusted scope", tenant.Scope{}, func(context.Context, string) (bool, error) { t.Fatal("called without scope"); return false, nil }, nil, 403},
		{"denied at operation", tenant.Scope{}, nil, ErrForbidden, 403},
		{"invalid credential", tenant.Scope{}, nil, ErrUnauthenticated, 401},
		{"operation authority down", tenant.Scope{}, nil, errors.New("private provider detail"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := ProductReadPilotHandler(&pgxpool.Pool{}, func(context.Context, string) (tenant.Scope, ProductReadDecision, error) {
				return tc.scope, tc.check, tc.err
			})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, "/v1/products/1", nil)
			r.Header.Set("Authorization", "Bearer fixture")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || strings.Contains(w.Body.String(), "private provider detail") {
				t.Fatalf("status %d body %s", w.Code, w.Body)
			}
		})
	}
}

func testProductReadPilot(t *testing.T, dsn string) {
	t.Helper()
	var mode atomic.Int32
	var calls atomic.Int32
	start := func(ctx context.Context, listener net.Listener) error {
		return ServeProductReadPilot(ctx, listener, dsn, 4, func(_ context.Context, bearer string) (tenant.Scope, ProductReadDecision, error) {
			var scope tenant.Scope
			switch bearer {
			case "pilot-tenant-a":
				scope = tenant.Scope{TenantID: 10, CallerID: "pilot-a"}
			case "pilot-tenant-b":
				scope = tenant.Scope{TenantID: 20, CallerID: "pilot-b"}
			default:
				return tenant.Scope{}, nil, ErrUnauthenticated
			}
			return scope, func(_ context.Context, ref string) (bool, error) {
				calls.Add(1)
				switch mode.Load() {
				case 1:
					return false, nil
				case 2:
					// Even a contradictory affirmative result with an error cannot grant access.
					return true, errors.New("private provider detail")
				default:
					return ref != "", nil
				}
			}, nil
		})
	}
	url := startProductsService(t, start)
	request := func(token, method, path string, status int) string {
		t.Helper()
		return productsRequest(t, url, token, method, path, "", status)
	}
	// productsRequest supplies X-Tenant-ID: 20 for every request; it must
	// never override the scope derived from the credential.
	if body := request("pilot-tenant-a", "GET", "/products/1", 200); !strings.Contains(body, "\"name\":\"A\"") {
		t.Fatalf("tenant A got the wrong product: %s", body)
	}
	if body := request("pilot-tenant-b", "GET", "/products/1", 200); !strings.Contains(body, "\"name\":\"B\"") {
		t.Fatalf("tenant B got the wrong product: %s", body)
	}
	request("pilot-tenant-a", "GET", "/products/2", 403)
	request("pilot-tenant-a", "GET", "/products/not-an-id", 400)
	request("", "GET", "/products/1", 401)
	request("pilot-tenant-a", "GET", "/products", 403)
	request("pilot-tenant-a", "DELETE", "/products/1", 403)
	if got := calls.Load(); got != 2 {
		t.Fatalf("exact decision count after routing and binding: %d", got)
	}
	mode.Store(1)
	request("pilot-tenant-a", "GET", "/products/1", 403)
	mode.Store(2)
	if body := request("pilot-tenant-a", "GET", "/products/1", 503); strings.Contains(body, "private provider detail") {
		t.Fatalf("provider details leaked: %s", body)
	}
	if got := calls.Load(); got != 4 {
		t.Fatalf("decision reused or duplicated: count %d", got)
	}
}
