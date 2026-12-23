//go:build ignore

package postgresgrants

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	otelx "github.com/yuyaiq/yuyaiq-backend-framework/adapters/otel"
	"github.com/yuyaiq/yuyaiq-backend-framework/oauthclient/lifecycle"
	logpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

const refreshOperation = "grant.refresh"

func init() {
	c3Observe = func(t *testing.T, ctx context.Context) (context.Context, func(bool)) {
		replica := os.Getenv("YBF_D15_REPLICA")
		if replica == "" {
			return ctx, func(bool) {}
		}
		if replica != "lab-replica-a" && replica != "lab-replica-b" {
			t.Fatal("unknown test replica")
		}
		cfg := otelx.DefaultConfig(replica)
		cfg.Endpoint = os.Getenv("YBF_D15_ENDPOINT")
		if !strings.HasPrefix(cfg.Endpoint, "http://127.0.0.1:") {
			t.Fatal("dedicated loopback receiver only")
		}
		cfg.SampleRate, cfg.RemoteLogs = 1, true
		cfg.ExportInterval, cfg.ExportTimeout, cfg.ShutdownTimeout = 10*time.Second, time.Second, 2*time.Second
		cfg.OperationNames = []string{refreshOperation}
		tel, err := otelx.New(ctx, cfg)
		if err != nil {
			t.Fatal("could not select the existing telemetry adapter")
		}
		t.Cleanup(func() {
			if tel.Shutdown(context.Background()) != nil || tel.ExportFailures() != 0 {
				t.Error("telemetry lifecycle did not complete")
			}
		})
		ctx, end := tel.StartOperation(ctx, refreshOperation)
		return ctx, func(ok bool) {
			tel.LogOperation(ctx, nil, refreshOperation, ok)
			end(ok)
			if tel.Flush(context.Background()) != nil || tel.ExportFailures() != 0 {
				t.Fatal("telemetry flush did not complete")
			}
		}
	}
}

type d15Packet struct {
	path string
	body []byte
}

func d15Receiver(t *testing.T) (*httptest.Server, func() []d15Packet) {
	t.Helper()
	var mu sync.Mutex
	var packets []d15Packet
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("unexpected OTLP envelope")
			w.WriteHeader(400)
			return
		}
		for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization", "Baggage", "Traceparent", "Tracestate", "X-Tenant", "X-Subject"} {
			if r.Header.Get(h) != "" {
				t.Error("unexpected sensitive or caller-controlled OTLP header")
				w.WriteHeader(400)
				return
			}
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
		if err != nil || len(body) == 0 || len(body) > 1<<20 {
			t.Error("empty or invalid OTLP packet")
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if len(packets) == 64 {
			t.Error("OTLP fixture exceeded bounded packet budget")
			w.WriteHeader(429)
			return
		}
		packets = append(packets, d15Packet{r.URL.Path, body})
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(200)
	}))
	t.Cleanup(server.Close)
	return server, func() []d15Packet {
		mu.Lock()
		defer mu.Unlock()
		return append([]d15Packet(nil), packets...)
	}
}

func d15Attrs(t *testing.T, attrs []*commonpb.KeyValue, allowed ...string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, a := range attrs {
		if !slices.Contains(allowed, a.Key) || a.GetValue().GetStringValue() == "" {
			t.Fatal("unexpected OTLP attribute or value type")
		}
		if _, duplicate := out[a.Key]; duplicate {
			t.Fatal("duplicate OTLP attribute")
		}
		out[a.Key] = a.Value.GetStringValue()
	}
	return out
}

type d15Evidence struct {
	spans, logs     map[string]string
	count, duration map[string]bool
}

func d15Validate(t *testing.T, packets []d15Packet, private []string) {
	t.Helper()
	observed := map[string]*d15Evidence{}
	replica := func(r *resourcepb.Resource) *d15Evidence {
		service := d15Attrs(t, r.GetAttributes(), "service.name")["service.name"]
		if service != "lab-replica-a" && service != "lab-replica-b" {
			t.Fatal("signal not attributable to an expected replica")
		}
		e := observed[service]
		if e == nil {
			e = &d15Evidence{map[string]string{}, map[string]string{}, map[string]bool{}, map[string]bool{}}
			observed[service] = e
		}
		return e
	}
	outcome := func(attrs []*commonpb.KeyValue) string {
		m := d15Attrs(t, attrs, "ybf.operation.name", "ybf.operation.outcome")
		if m["ybf.operation.name"] != refreshOperation || (m["ybf.operation.outcome"] != "ok" && m["ybf.operation.outcome"] != "error") {
			t.Fatal("invalid telemetry classification")
		}
		return m["ybf.operation.outcome"]
	}
	for _, p := range packets {
		var msg proto.Message
		switch p.path {
		case "/v1/traces":
			msg = &tracepb.ExportTraceServiceRequest{}
		case "/v1/metrics":
			msg = &metricpb.ExportMetricsServiceRequest{}
		case "/v1/logs":
			msg = &logpb.ExportLogsServiceRequest{}
		default:
			t.Fatal("unexpected signal")
		}
		if proto.Unmarshal(p.body, msg) != nil {
			t.Fatal("invalid OTLP protobuf")
		}
		decoded, err := protojson.Marshal(msg)
		if err != nil {
			t.Fatal("could not inspect decoded OTLP")
		}
		for _, s := range private {
			value := []byte(s)
			for _, marker := range [][]byte{value, []byte(hex.EncodeToString(value)), []byte(base64.StdEncoding.EncodeToString(value)), []byte(base64.RawURLEncoding.EncodeToString(value))} {
				if bytes.Contains(p.body, marker) || bytes.Contains(decoded, marker) {
					t.Fatal("sensitive fixture canary reached the receiver")
				}
			}
		}
		switch x := msg.(type) {
		case *tracepb.ExportTraceServiceRequest:
			for _, r := range x.ResourceSpans {
				e := replica(r.Resource)
				for _, scope := range r.ScopeSpans {
					for _, s := range scope.Spans {
						a := d15Attrs(t, s.Attributes, "ybf.operation.name", "error.type")
						result := "ok"
						if s.GetStatus().GetCode() == 2 && a["error.type"] == "operation_error" {
							result = "error"
						} else if s.GetStatus().GetCode() != 0 || len(a) != 1 {
							t.Fatal("unexpected span classification")
						}
						if s.Name != refreshOperation || a["ybf.operation.name"] != refreshOperation || len(s.TraceId) != 16 || len(s.SpanId) != 8 ||
							len(s.ParentSpanId) != 0 || s.TraceState != "" || len(s.Events) != 0 || len(s.Links) != 0 || s.GetStatus().GetMessage() != "" || e.spans[result] != "" {
							t.Fatal("unexpected trace or duplicate test operation")
						}
						e.spans[result] = string(s.TraceId) + string(s.SpanId)
					}
				}
			}
		case *metricpb.ExportMetricsServiceRequest:
			for _, r := range x.ResourceMetrics {
				e := replica(r.Resource)
				for _, scope := range r.ScopeMetrics {
					for _, m := range scope.Metrics {
						switch m.Name {
						case "ybf.operation.requests":
							for _, d := range m.GetSum().GetDataPoints() {
								if d.GetAsInt() != 1 || len(d.Exemplars) != 0 {
									t.Fatal("unexpected operation count")
								}
								e.count[outcome(d.Attributes)] = true
							}
						case "ybf.operation.duration":
							for _, d := range m.GetHistogram().GetDataPoints() {
								if d.Count != 1 || d.GetSum() <= 0 || len(d.Exemplars) != 0 {
									t.Fatal("unexpected operation duration")
								}
								e.duration[outcome(d.Attributes)] = true
							}
						default:
							t.Fatal("unexpected metric family")
						}
					}
				}
			}
		case *logpb.ExportLogsServiceRequest:
			for _, r := range x.ResourceLogs {
				e := replica(r.Resource)
				for _, scope := range r.ScopeLogs {
					for _, l := range scope.LogRecords {
						result := outcome(l.Attributes)
						if l.GetBody().GetStringValue() != "operation completed" || len(l.TraceId) != 16 || len(l.SpanId) != 8 || e.logs[result] != "" ||
							(result == "ok" && l.SeverityText != "INFO") || (result == "error" && l.SeverityText != "ERROR") {
							t.Fatal("unexpected operational log")
						}
						e.logs[result] = string(l.TraceId) + string(l.SpanId)
					}
				}
			}
		}
	}
	for _, name := range []string{"lab-replica-a", "lab-replica-b"} {
		e := observed[name]
		for _, result := range []string{"ok", "error"} {
			if e == nil || e.spans[result] == "" || e.spans[result] != e.logs[result] || !e.count[result] || !e.duration[result] {
				t.Fatal("missing or uncorrelated received signal for " + name + "/" + result)
			}
			t.Logf("%s %s: 1 span, 1 correlated log, counter=1, histogram count=1; canaries absent", name, result)
		}
	}
}

func TestREFD15Wire(t *testing.T) {
	labDSN(t, writer)
	// The existing adapter rejects ambient resource metadata for remote logs.
	// Isolate test children from ambient SDK configuration altogether.
	for _, entry := range os.Environ() {
		if key, _, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(key, "OTEL_") {
			t.Setenv(key, "")
		}
	}
	otlp, received := d15Receiver(t)
	private := []string{"synthetic-code", "synthetic-at", strings.Repeat("v", 43), "isolated-synthetic-client-material", "fixture-policy", "fixture-cfg", "synthetic-ref-synthetic-client", "subject-a", resource}
	type replicaRun struct {
		name  string
		lab   *mpLab
		ok    *c3Process
		calls *atomic.Int32
	}
	var runs []replicaRun
	pids := map[int]bool{}
	verifyPID := func(p *c3Process) {
		if p.cmd.Process.Pid == os.Getpid() || pids[p.cmd.Process.Pid] {
			t.Fatal("distinct consumer process not established")
		}
		pids[p.cmd.Process.Pid] = true
	}
	for i, name := range []string{"lab-replica-a", "lab-replica-b"} {
		at, rt, mutation, denied := randomToken(t), randomToken(t), randomToken(t), randomToken(t)
		calls := new(atomic.Int32)
		lab := c3Fixture(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": at, "refresh_token": rt, "scope": "read", "token_type": "Bearer", "expires_in": 30})
		})
		key, err := os.ReadFile(lab.keyfile)
		if err != nil {
			t.Fatal("synthetic isolation fixture unavailable")
		}
		private = append(private, at, rt, mutation, denied, lab.rtCanary, lab.key.GrantID, lab.f.origin, string(key), hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key))
		clear(key)
		before := lab.admit(lab.poolStore, lab.ctx, lab.key)
		env := []string{"YBF_D15_REPLICA=" + name, "YBF_D15_ENDPOINT=" + otlp.URL}
		tenant, caller := lab.key.Tenant, lab.key.Principal
		if i == 0 {
			tenant = strconv.Itoa(14158702 + i)
			private = append(private, tenant)
		} else {
			env = append(env, "YBF_C3_WRONG_RESOURCE=1")
			private = append(private, "https://resources.fixture.example/other")
		}
		bad := lab.startFor("refresh", denied, tenant, caller, lab.key, "synthetic-client", env...)
		verifyPID(bad)
		lab.result(bad, false)
		after := lab.admit(lab.poolStore, lab.ctx, lab.key)
		if before.cp.Guard != after.cp.Guard || !bytes.Equal(before.rawEnvelope, after.rawEnvelope) || calls.Load() != 0 {
			t.Fatal("invalid evidence reached dispatch or modified the grant")
		}
		ok := lab.startFor("refresh", mutation, lab.key.Tenant, caller, lab.key, "synthetic-client", env[:2]...)
		verifyPID(ok)
		runs = append(runs, replicaRun{name, lab, ok, calls})
	}
	for _, r := range runs {
		r.lab.result(r.ok, true)
		row := r.lab.admit(r.lab.poolStore, r.lab.ctx, r.lab.key)
		if r.calls.Load() != 1 || row.cp.State != lifecycle.Active || row.cp.Guard.Generation != 2 {
			t.Fatal("the valid profile did not commit one refresh: " + r.name)
		}
	}
	packets := received()
	d15Validate(t, packets, private)
	t.Logf("received %d packets from %d independent consumer processes (two logical replicas); sanitized evidence only", len(packets), len(pids))
}
