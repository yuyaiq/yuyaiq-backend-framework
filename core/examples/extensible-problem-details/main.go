// Command extensible-problem-details demonstrates Problem Details in a local
// HTTP lab. It does not implement inventory, persistence or authorization.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
)

func handler() (http.Handler, error) {
	catalog, err := problem.NewCatalog([]problem.Definition{
		{
			Code: "PRODUCT_VALIDATION_FAILED", Type: "urn:yuya:inventory:validation",
			Title: "Validation failed", Status: http.StatusUnprocessableEntity,
			Fields: []problem.FieldRule{
				{Pointer: "/name", Code: "REQUIRED"},
				{Pointer: "/items/*/price", Code: "OUT_OF_RANGE", IndexTokens: []int{1}},
			},
			Extensions: []problem.ExtensionRule{
				{Name: "stage", Kind: problem.EnumExtension, Values: []string{"binding"}},
			},
		},
		{
			Code: "PRODUCT_CONFLICT", Type: "https://inventory.example/problems/product-conflict",
			Title: "Product conflict", Status: http.StatusConflict,
			Detail: "The requested operation conflicts with an existing product.",
		},
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /validation", func(w http.ResponseWriter, r *http.Request) {
		// Lab scenario: public locations from schema, not from request data.
		// Use a server-owned ID if the host cannot trust client correlation.
		_ = catalog.Write(w, "PRODUCT_VALIDATION_FAILED", problem.Occurrence{
			CorrelationID: httpx.CorrelationID(r.Context()),
			Fields: []problem.FieldError{
				{Pointer: "/name", Code: "REQUIRED"},
				{Pointer: "/items/0/price", Code: "OUT_OF_RANGE"},
			},
			Extensions: []problem.Extension{problem.ExtEnum("stage", "binding")},
		})
	})
	mux.HandleFunc("POST /conflict", func(w http.ResponseWriter, r *http.Request) {
		_ = catalog.Write(w, "PRODUCT_CONFLICT", problem.Occurrence{CorrelationID: httpx.CorrelationID(r.Context())})
	})
	mux.HandleFunc("POST /unknown", func(w http.ResponseWriter, r *http.Request) {
		_ = catalog.Write(w, "UNDECLARED_LAB_CODE", problem.Occurrence{CorrelationID: httpx.CorrelationID(r.Context())})
	})
	mux.HandleFunc("POST /invalid-extension", func(w http.ResponseWriter, r *http.Request) {
		_ = catalog.Write(w, "PRODUCT_VALIDATION_FAILED", problem.Occurrence{
			CorrelationID: httpx.CorrelationID(r.Context()),
			Extensions:    []problem.Extension{problem.ExtBool("stage", false)},
		})
	})
	return httpx.RequestScope(time.Second, mux), nil
}

func main() {
	ctx, stop := foundation.ProcessContext(context.Background())
	defer stop()
	cfg := foundation.DefaultHTTP()
	cfg.Addr = "127.0.0.1:8080"
	if err := foundation.RunHTTP(ctx, cfg, func(context.Context) (http.Handler, func(), error) {
		h, err := handler()
		return h, nil, err
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
