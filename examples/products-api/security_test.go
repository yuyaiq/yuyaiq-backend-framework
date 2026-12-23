package products

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

func TestProtectedOperationsAuthorizeBeforeBinding(t *testing.T) {
	routes := []struct{ name, method, path, body, media string }{
		{"ListProducts", "GET", "/v1/products?limit=0", "", ""},
		{"GetProduct", "GET", "/v1/products/not-an-id", "", ""},
		{"CreateProduct", "POST", "/v1/products", "{", "application/json"},
		{"UpdateProduct", "PATCH", "/v1/products/1", "{", "application/merge-patch+json"},
		{"DeleteProduct", "DELETE", "/v1/products/not-an-id", "", ""},
		{"GetTransfer", "GET", "/v1/inventory/transfers/" + strings.Repeat("x", 129), "", ""},
		{"PutTransfer", "PUT", "/v1/inventory/transfers/key", "{", "application/json"},
	}
	cases := []struct {
		name          string
		headers       []string
		status, calls int
	}{
		{"absent", nil, 401, 0},
		{"empty", []string{"Bearer "}, 401, 0},
		{"whitespace", []string{"Bearer  fixture"}, 401, 0},
		{"wrong scheme", []string{"Basic fixture"}, 401, 0},
		{"duplicate", []string{"Bearer fixture", "Bearer fixture"}, 401, 0},
		{"combined", []string{"Bearer fixture,other"}, 401, 0},
		{"denied", []string{"Bearer denied"}, 403, 1},
		{"authorized and invalid body or params", []string{"bEaReR fixture="}, 400, 1},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					var calls int
					// An uninitialized pool is deliberate: every case must stop before storage.
					h, err := Handler(&pgxpool.Pool{}, func(_ context.Context, op, token string) (tenant.Scope, error) {
						calls++
						if op != route.name {
							t.Errorf("authorization operation=%q want=%q", op, route.name)
						}
						if token == "denied" {
							return tenant.Scope{}, ErrForbidden
						}
						if token != "fixture=" {
							t.Errorf("unexpected token %q", token)
						}
						return tenant.Scope{TenantID: 10, CallerID: "fixture"}, nil
					})
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
					if route.media != "" {
						req.Header.Set("Content-Type", route.media)
					}
					for _, h := range tc.headers {
						req.Header.Add("Authorization", h)
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, req)
					if w.Code != tc.status || calls != tc.calls {
						t.Fatalf("status=%d authorizations=%d body=%s", w.Code, calls, w.Body)
					}
					if tc.status == 401 && w.Header().Get("WWW-Authenticate") != "Bearer" {
						t.Fatal("missing bearer challenge")
					}
				})
			}
		})
	}
}
