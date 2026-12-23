package observe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/httpx"
)

func logger(t *testing.T, w io.Writer, level slog.Level) *slog.Logger {
	t.Helper()
	l, err := NewLogger(w, LogConfig{
		Service: "products-api", Version: "0.1.0", Environment: "sandbox", Level: level,
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func decode(t *testing.T, stream *bytes.Buffer) []map[string]any {
	t.Helper()
	rows := []map[string]any{}
	d := json.NewDecoder(stream)
	for {
		var row map[string]any
		err := d.Decode(&row)
		if err == io.EOF {
			return rows
		}
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
}

func TestLoggingSafeFieldsAndTraceCorrelation(t *testing.T) {
	var out bytes.Buffer
	l := logger(t, &out, slog.LevelDebug)
	const traceID = "0123456789abcdef0123456789abcdef"
	const spanID = "fedcba9876543210"
	cfg := HTTPConfig{
		Logger: l,
		Routes: []string{"/products/{id}"},
		Route: func(r *http.Request) string {
			if strings.HasPrefix(r.URL.Path, "/products/") {
				return "/products/{id}"
			}
			return r.URL.Path
		},
		Start: func(r *http.Request, _, _ string) (*http.Request, func(int, time.Duration, string)) {
			return r.WithContext(WithTrace(r.Context(), traceID, spanID)), nil
		},
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-secret" {
			t.Error("headers changed")
		}
		Logger(r.Context(), l).DebugContext(r.Context(), "operation.started")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "response-secret")
	})
	handler := httpx.RequestScope(time.Second, HTTP(cfg, next))
	request := httptest.NewRequest("CLIENT_SECRET", "/products/private-id?dsn=database-secret", strings.NewReader("request-body-secret"))
	request.Header.Set(httpx.CorrelationHeader, "client-secret")
	request.Header.Set("Authorization", "Bearer token-secret")
	request.Header.Set("Cookie", "session=cookie-secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, request)
	if w.Code != http.StatusOK || w.Body.String() != "response-secret" ||
		w.Header().Get("Content-Type") != "text/plain" ||
		w.Header().Get(httpx.CorrelationHeader) != "client-secret" {
		t.Fatalf("wire contract changed: %d, %v, %s", w.Code, w.Header(), w.Body)
	}
	if strings.Contains(out.String(), "secret") || strings.Contains(out.String(), "private-id") {
		t.Fatal("sensitive request fields leaked")
	}
	rows := decode(t, &out)
	if len(rows) != 2 {
		t.Fatalf("expected contextual and completion record: %v", rows)
	}
	for i, row := range rows {
		if row["service.name"] != "products-api" || row["service.version"] != "0.1.0" ||
			row["deployment.environment.name"] != "sandbox" || row["trace_id"] != traceID || row["span_id"] != spanID ||
			row["correlation_id"] != nil || !validHexID(row["request_id"].(string), 32) {
			t.Fatalf("record %d has wrong metadata: %v", i, row)
		}
	}
	complete := rows[1]
	if rows[0]["request_id"] != complete["request_id"] || w.Header().Get(httpx.RequestIDHeader) != complete["request_id"] || complete["status"] != float64(200) ||
		complete["outcome"] != "completed" || complete["route"] != "/products/{id}" ||
		complete["method"] != "OTHER" || complete["duration_ms"].(float64) < 0 {
		t.Fatalf("unexpected completion: %v", complete)
	}
}

func TestLogLevelsInjectionDefaultsAndInvalidTrace(t *testing.T) {
	var out bytes.Buffer
	// An ordinary injected logger need not come from NewLogger.
	l := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelWarn}))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusBadRequest)
		case http.MethodPost:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	cfg := HTTPConfig{
		Logger: l,
		Routes: []string{"one"},
		Route:  func(r *http.Request) string { return r.URL.Path },
		Start: func(r *http.Request, _, _ string) (*http.Request, func(int, time.Duration, string)) {
			ctx := WithTrace(r.Context(), strings.Repeat("0", 32), "0123456789abcdef")
			return r.WithContext(ctx), nil
		},
	}
	h := httpx.RequestScope(time.Second, HTTP(cfg, next))
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPost} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/private/identifier", nil))
	}
	rows := decode(t, &out)
	if len(rows) != 2 || rows[0]["level"] != "WARN" || rows[0]["status"] != float64(400) ||
		rows[1]["level"] != "ERROR" || rows[1]["status"] != float64(503) {
		t.Fatalf("logger level or status mapping wrong: %v", rows)
	}
	for _, row := range rows {
		if row["trace_id"] != nil || row["span_id"] != nil || row["route"] != "unmatched" ||
			row["request_id"] != row["correlation_id"] {
			t.Fatalf("unexpected metadata: %v", row)
		}
	}
	if _, err := NewLogger(&out, LogConfig{Service: "query=invalid-value"}); err == nil ||
		strings.Contains(err.Error(), "invalid-value") {
		t.Fatalf("service metadata was not safely rejected: %v", err)
	}
	configured := logger(t, &out, slog.LevelError)
	if configured.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("configured JSON logger did not honor level")
	}
	if _, err := NewLogger(nil, LogConfig{Service: "a"}); err == nil {
		t.Fatal("nil writer accepted")
	}
	if Logger(context.Background(), nil).Enabled(context.Background(), slog.LevelError) {
		t.Fatal("nil logger used global default")
	}
}

func TestConcurrentCorrelationsAreUnique(t *testing.T) {
	var out bytes.Buffer
	l := logger(t, &out, slog.LevelInfo)
	h := HTTP(HTTPConfig{Logger: l}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	const count = 48
	var group sync.WaitGroup
	for range count {
		group.Go(func() {
			r := httptest.NewRequest(http.MethodGet, "/client-value", nil)
			h.ServeHTTP(httptest.NewRecorder(), r)
		})
	}
	group.Wait()
	rows := decode(t, &out)
	if len(rows) != count {
		t.Fatalf("got %d records", len(rows))
	}
	seen := map[string]struct{}{}
	for _, row := range rows {
		id := row["request_id"].(string)
		if !validHexID(id, 32) {
			t.Fatal("missing server-generated ID")
		}
		if _, ok := seen[id]; ok {
			t.Fatal("request ID was reused")
		}
		seen[id] = struct{}{}
	}
}

type plainWriter struct {
	header   http.Header
	statuses []int
	body     bytes.Buffer
}

func (w *plainWriter) Header() http.Header { return w.header }
func (w *plainWriter) WriteHeader(status int) {
	w.statuses = append(w.statuses, status)
}
func (w *plainWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

type streamingWriter struct {
	*plainWriter
	flushed  bool
	hijacked bool
	pushed   bool
	deadline time.Time
	conn     net.Conn
}

func (w *streamingWriter) Flush() { w.flushed = true }
func (w *streamingWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return w.conn, nil, nil
}
func (w *streamingWriter) Push(string, *http.PushOptions) error {
	w.pushed = true
	return nil
}
func (w *streamingWriter) SetWriteDeadline(t time.Time) error { w.deadline = t; return nil }

func TestResponseSemanticsAndOptionalInterfaces(t *testing.T) {
	var observed Result
	hook := func(r *http.Request, _, _ string) (*http.Request, func(int, time.Duration, string)) {
		return r, func(status int, duration time.Duration, outcome string) { observed = Result{status, duration, outcome} }
	}
	plain := &plainWriter{header: http.Header{}}
	h := HTTP(HTTPConfig{Start: hook}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); ok {
			t.Error("falsely advertises Flusher")
		}
		if _, ok := w.(http.Hijacker); ok {
			t.Error("falsely advertises Hijacker")
		}
		if _, ok := w.(http.Pusher); ok {
			t.Error("falsely advertises Pusher")
		}
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("body"))
	}))
	h.ServeHTTP(plain, httptest.NewRequest(http.MethodGet, "/", nil))
	if len(plain.statuses) != 2 || plain.statuses[0] != 103 || plain.statuses[1] != 202 ||
		plain.body.String() != "body" || observed.Status != 202 {
		t.Fatalf("unexpected response: %+v; observation %+v", plain, observed)
	}

	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	stream := &streamingWriter{plainWriter: &plainWriter{header: http.Header{}}, conn: c}
	deadline := time.Unix(23, 0)
	h = HTTP(HTTPConfig{Start: hook}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		if err := controller.SetWriteDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := controller.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := w.(http.Pusher).Push("/static", nil); err != nil {
			t.Fatal(err)
		}
		if got, _, err := controller.Hijack(); err != nil || got != c {
			t.Fatalf("hijack returned %v, %v", got, err)
		}
	}))
	h.ServeHTTP(stream, httptest.NewRequest(http.MethodGet, "/", nil))
	if !stream.flushed || !stream.hijacked || !stream.pushed || !stream.deadline.Equal(deadline) ||
		observed.Status != http.StatusOK || observed.Outcome != "hijacked" {
		t.Fatalf("streaming interfaces or status not preserved: %+v %+v", stream, observed)
	}
}

func TestActualStreamingFlush(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(HTTP(HTTPConfig{Start: func(r *http.Request, _, _ string) (*http.Request, func(int, time.Duration, string)) {
		return r, nil
	}}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "second\n")
	})))
	defer server.Close()
	defer close(release)
	client := server.Client()
	client.Timeout = 2 * time.Second
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || line != "first\n" || res.StatusCode != http.StatusOK {
		t.Fatalf("the first chunk was not flushed before handler completed: %q %v", line, err)
	}
}

func TestBodyLimitPreservesTransportConnectionClose(t *testing.T) {
	cfg := HTTPConfig{Start: func(r *http.Request, _, _ string) (*http.Request, func(int, time.Duration, string)) { return r, nil }}
	next := httpx.JSONBody(1, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("oversized body reached its handler")
	}), "application/json")
	s := httptest.NewServer(HTTP(cfg, next))
	defer s.Close()
	client := s.Client()
	client.Timeout = time.Second
	res, err := client.Post(s.URL, "application/json", strings.NewReader("[0]"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge || !res.Close {
		t.Fatalf("oversized response changed: %d close=%v", res.StatusCode, res.Close)
	}
}

func TestCancellationAndPanicDoNotLeakDetails(t *testing.T) {
	var out bytes.Buffer
	l := logger(t, &out, slog.LevelInfo)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	child, cancel := context.WithCancel(r.Context())
	cancel()
	HTTP(HTTPConfig{Logger: l}, http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		if !errors.Is(req.Context().Err(), context.Canceled) {
			t.Error("context cancellation lost")
		}
	})).ServeHTTP(httptest.NewRecorder(), r.WithContext(child))
	const panicValue = "sensitive panic value"
	func() {
		defer func() {
			if recover() != http.ErrAbortHandler {
				t.Error("panic did not propagate as the safe abort sentinel")
			}
		}()
		HTTP(HTTPConfig{Logger: l}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			panic(panicValue)
		})).ServeHTTP(httptest.NewRecorder(), r)
	}()
	if strings.Contains(out.String(), panicValue) {
		t.Fatal("panic detail escaped into observability")
	}
	rows := decode(t, &out)
	if len(rows) != 2 || rows[0]["outcome"] != "canceled" || rows[0]["status"] != float64(0) ||
		rows[1]["outcome"] != "panic" || rows[1]["status"] != float64(202) || rows[1]["level"] != "ERROR" {
		t.Fatalf("unexpected error classification: %v", rows)
	}
}

func TestPanicAbortsTransportWithoutSecretServerLog(t *testing.T) {
	var messages, serverLogs bytes.Buffer
	l := logger(t, &messages, slog.LevelInfo)
	h := HTTP(HTTPConfig{Logger: l}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("private-panic-secret")
	}))
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(&serverLogs, "", 0)
	s.Start()
	res, err := s.Client().Get(s.URL)
	s.Close() // waits for request processing before inspecting log buffers
	if res != nil {
		res.Body.Close()
	}
	if err == nil {
		t.Fatal("panic did not abort the transport")
	}
	if strings.Contains(serverLogs.String()+messages.String(), "private-panic-secret") {
		t.Fatal("panic payload leaked into operational logs")
	}
	rows := decode(t, &messages)
	if len(rows) != 1 || rows[0]["outcome"] != "panic" {
		t.Fatalf("missing stable panic event: %v", rows)
	}
}
