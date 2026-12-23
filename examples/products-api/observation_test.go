package products

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/observe"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tenant"
)

func TestObservedProductsPreservesAuthorizationAndHealth(t *testing.T) {
	pool, err := pgxpool.New(t.Context(), "postgres://placeholder@127.0.0.1:1/placeholder")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var events bytes.Buffer
	var routes []string
	logger, err := observe.NewLogger(&events, observe.LogConfig{Service: "products", Level: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := HandlerObserved(pool, func(_ context.Context, _ string, bearer string) (tenant.Scope, error) {
		if bearer != "Private-Synthetic-Credential" {
			return tenant.Scope{}, errors.New("wrong fixture credential")
		}
		return tenant.Scope{}, ErrForbidden
	}, observe.HTTPConfig{Logger: logger, Start: func(r *http.Request, method, route string) (*http.Request, func(int, time.Duration, string)) {
		routes = append(routes, route)
		return r, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		target string
		want   int
	}{
		{"/v1/products/44100256?token=private-query-value", http.StatusForbidden},
		{"/health/live", http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodGet, c.target, nil)
		req.Header.Set("Authorization", "Bearer Private-Synthetic-Credential")
		req.Header.Set("X-Correlation-ID", "private-external-id")
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != c.want || res.Header().Get("X-Correlation-ID") != "private-external-id" {
			t.Fatalf("changed response contract: %d / %s", res.Code, res.Header().Get("X-Correlation-ID"))
		}
	}
	if len(routes) != 2 || routes[0] != "GetProduct" || routes[1] != "/health/live" {
		t.Fatalf("not normalized: %q", routes)
	}
	for _, secret := range []string{"44100256", "Private-Synthetic-Credential", "private-query-value", "private-external-id"} {
		if strings.Contains(events.String(), secret) {
			t.Fatal("request data leaked into telemetry")
		}
	}
}
