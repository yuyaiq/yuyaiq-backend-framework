package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/foundation"
)

func TestHTTPConsumer(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("isolated loopback unavailable", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- foundation.ServeHTTP(ctx, foundation.DefaultHTTP(), listener, func(context.Context) (http.Handler, func(), error) {
			h, err := handler()
			return h, nil, err
		})
	}()
	client := &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("listener did not drain")
		}
	}()
	const marker = "SQL_SYNTHETIC_PRIVATE_MARKER"
	for _, tc := range []struct {
		path string
		code int
		wire string
	}{
		{"/validation", 422, `{"type":"urn:yuya:inventory:validation","title":"Validation failed","status":422,"code":"PRODUCT_VALIDATION_FAILED","correlationId":"lab.req-1","errors":[{"pointer":"/items/0/price","code":"OUT_OF_RANGE"},{"pointer":"/name","code":"REQUIRED"}],"stage":"binding"}`},
		{"/conflict", 409, `{"type":"https://inventory.example/problems/product-conflict","title":"Product conflict","status":409,"code":"PRODUCT_CONFLICT","detail":"The requested operation conflicts with an existing product.","correlationId":"lab.req-1"}`},
		{"/unknown", 500, `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"YBF_INTERNAL_ERROR","correlationId":"lab.req-1"}`},
		{"/invalid-extension", 500, `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"YBF_INTERNAL_ERROR","correlationId":"lab.req-1"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			r, err := http.NewRequest(http.MethodPost, "http://"+listener.Addr().String()+tc.path, strings.NewReader(marker))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("X-Correlation-ID", "lab.req-1")
			r.Header.Set("Authorization", "Bearer "+marker)
			res, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != tc.code || res.Header.Get("Content-Type") != "application/problem+json" ||
				res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("X-Correlation-ID") != "lab.req-1" ||
				strings.Contains(string(b), marker) || strings.Contains(string(b), "UNDECLARED_LAB_CODE") {
				t.Fatal("bad response metadata, or request leaked")
			}
			var actual, expected map[string]any
			if json.Unmarshal(b, &actual) != nil || json.Unmarshal([]byte(tc.wire), &expected) != nil || !reflect.DeepEqual(actual, expected) {
				t.Fatal("bad wire contract")
			}
			t.Logf("HTTP %d; application/problem+json; nosniff; %s", res.StatusCode, strings.TrimSpace(string(b)))
		})
	}
}
