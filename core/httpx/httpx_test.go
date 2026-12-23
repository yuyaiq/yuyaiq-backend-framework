package httpx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestJSONPolicy(t *testing.T) {
	handler := RequestScope(time.Second, JSONBody(32, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || string(data) != `{"amount":"9007199254740993.01"}` {
			t.Errorf("body %q, error %v", data, err)
		}
		w.WriteHeader(204)
	}), "application/json"))
	for _, tc := range []struct {
		body, media string
		status      int
	}{
		{`{"amount":"9007199254740993.01"}`, "application/json", 204},
		{`{"x":1,"\u0078":2}`, "application/json", 400},
		{"{} {}", "application/json", 400},
		{"\"\xff\"", "application/json", 400},
		{strings.Repeat(" ", 33), "application/json", 413},
		{"{}", "text/plain", 415},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
		r.Header.Set("Content-Type", tc.media)
		r.Header.Set(CorrelationHeader, "invalid id")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		id := w.Header().Get(CorrelationHeader)
		if w.Code != tc.status || !validCorrelation(id) {
			t.Errorf("body %q: status=%d correlation=%q", tc.body, w.Code, id)
		}
		if tc.status >= 400 && !strings.Contains(w.Body.String(), id) {
			t.Error("problem missing correlation ID")
		}
	}
}

func TestDrainCancelsActiveRequestAtDeadline(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	config := ServerConfig{
		ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second,
		IdleTimeout: time.Second, DrainTimeout: 100 * time.Millisecond, MaxHeaderBytes: 8192,
	}
	started := make(chan struct{})
	requestErr := make(chan error, 1)
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		requestErr <- r.Context().Err()
	})
	done := make(chan error, 1)
	go func() { done <- config.Serve(ctx, listener, handler) }()
	go func() {
		client := http.Client{Timeout: 3 * time.Second}
		response, err := client.Get("http://" + listener.Addr().String())
		if err == nil {
			response.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("request did not reach server")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
	select {
	case err := <-requestErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("request error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request remained active")
	}
}

func TestServeAbortsPanickedResponseAndKeepsServing(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	config := ServerConfig{ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: time.Second, DrainTimeout: time.Second, MaxHeaderBytes: 8192}
	done := make(chan error, 1)
	go func() {
		done <- config.Serve(ctx, listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/before":
				panic("private test detail")
			case "/after":
				w.Header().Set("Content-Length", "10")
				w.WriteHeader(http.StatusAccepted)
				_, _ = io.WriteString(w, "ok")
				if err := http.NewResponseController(w).Flush(); err != nil {
					panic(err)
				}
				panic("private test detail")
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("server did not stop")
		}
	}()
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 3 * time.Second, Transport: transport}
	addr := "http://" + listener.Addr().String()
	if response, err := client.Get(addr + "/before"); err == nil {
		response.Body.Close()
		t.Fatal("panic before headers did not abort response")
	} else if !errors.Is(err, io.EOF) {
		t.Fatalf("panic before headers: %v", err)
	}
	response, err := client.Get(addr + "/after")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusAccepted || string(body) != "ok" || !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("panic rewrote or did not abort response: status=%d body=%q err=%v", response.StatusCode, body, readErr)
	}
	response, err = client.Get(addr + "/next")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("server did not recover: %d", response.StatusCode)
	}
}
