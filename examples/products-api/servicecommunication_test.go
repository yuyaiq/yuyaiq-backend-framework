package products

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/svchttp"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
	"github.com/yuyaiq/yuyaiq-backend-framework/examples/products-api/internal/api"
)

type communicationBearer string

func (s communicationBearer) Bearer(context.Context, api.OperationName) (api.Bearer, error) {
	return api.Bearer{Token: string(s)}, nil
}

// TestProductsServiceCommunicationBoundary uses the actual Products handler
// and ogen client; authorization denials do not touch the unavailable pool.
// The PostgreSQL E2E below additionally verifies successful reads and RLS.
func TestProductsServiceCommunicationBoundary(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://127.0.0.1:1/disposable?sslmode=disable")
	if err != nil {
		t.Fatal("could not initialize disposable pool")
	}
	defer pool.Close()
	h, err := Handler(pool, func(context.Context, string, string) (tenant.Scope, error) {
		return tenant.Scope{}, ErrForbidden
	})
	if err != nil {
		t.Fatal("could not build Products handler")
	}
	server := httptest.NewServer(h)
	defer server.Close()
	verifyServiceCommunicationCases(t, server.URL+"/v1", false)
}

// verifyServiceCommunication is invoked after migrations and seed in the existing
// Products E2E. Reposición is represented by a separate generated HTTP client,
// not the IAM/WORKLOAD bridge; the disposable test authorizer is injected there.
func verifyServiceCommunication(t *testing.T, base string) {
	t.Helper()
	verifyServiceCommunicationCases(t, base, true)
}

func verifyServiceCommunicationCases(t *testing.T, base string, withPostgres bool) {
	t.Helper()
	parsed, err := url.Parse(base)
	if err != nil {
		t.Fatal("invalid disposable Products origin")
	}
	cfg := svchttp.DefaultConfig(parsed.Scheme + "://" + parsed.Host)
	cfg.AllowLoopbackHTTP = true
	var statuses []int
	cfg.Observe = func(_ context.Context, event svchttp.Event) {
		statuses = append(statuses, event.Status)
	}
	client, err := svchttp.New(cfg)
	if err != nil {
		t.Fatal("could not build service HTTP client")
	}
	defer client.Close()

	type call struct {
		name, bearer string
		status       int
		code         string
		productName  string
	}
	cases := []call{
		{name: "missing bearer", status: http.StatusUnauthorized, code: "UNAUTHENTICATED"},
		{name: "denied bearer", bearer: "denied", status: http.StatusForbidden, code: "FORBIDDEN"},
	}
	if withPostgres {
		// Both tenants own numeric ID 1; only the corresponding row may
		// cross the transport boundary.
		cases = append(cases, call{name: "tenant A", bearer: "alpha", status: http.StatusOK, productName: "A"},
			call{name: "tenant B", bearer: "beta", status: http.StatusOK, productName: "B"})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(statuses)
			generated, err := api.NewClient(base, communicationBearer(tc.bearer), api.WithClient(client))
			if err != nil {
				t.Fatal("could not wire ogen to svchttp")
			}
			res, err := generated.GetProduct(t.Context(), api.GetProductParams{ID: 1})
			if err != nil {
				t.Fatalf("Products contract decoding failed: %T", err)
			}
			if len(statuses) != before+1 || statuses[before] != tc.status {
				t.Fatal("unexpected native HTTP attempt status")
			}
			if tc.status == http.StatusOK {
				p, ok := res.(*api.Product)
				if !ok || p.ID != 1 || p.Name != tc.productName {
					t.Fatal("decoded the wrong tenant-local product")
				}
			} else {
				p, ok := res.(*api.DefaultProblemStatusCode)
				if !ok || p.StatusCode != tc.status || p.Response.Code != tc.code {
					t.Fatal("Products standards-compatible authorization problem changed")
				}
			}
		})
	}
	t.Log("PASS Products generated ogen client through native svchttp; authorization responses preserved")
	if withPostgres {
		t.Log("PASS two tenant scopes read only their own same-ID persisted rows through real Products HTTP")
	}
}
