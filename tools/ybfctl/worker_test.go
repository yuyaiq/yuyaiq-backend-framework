package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func workerFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("worker-fixtures/" + name + ".json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func workerRegistry(t *testing.T) registry {
	t.Helper()
	var r registry
	if e := decode(bytes.NewReader(catalog), &r); e != nil {
		t.Fatal(e)
	}
	return r
}
func TestWorkerContract(t *testing.T) {
	r := workerRegistry(t)
	for _, profile := range []string{"shipment", "inventory"} {
		t.Run(profile, func(t *testing.T) {
			raw := workerFixture(t, profile)
			p, e := planWorker(r, bytes.NewReader(raw))
			if e != nil {
				t.Fatal(e)
			}
			expected := []string{"durable-jobs", "postgres"}
			n := 3
			if profile == "inventory" {
				expected = []string{"durable-jobs", "otel-jobs", "postgres"}
				n = 4
			}
			if !reflect.DeepEqual(p.Capabilities, expected) || len(p.PrivateModules) != n || p.Schema != workerPlanSchema || len(p.InputSHA) != 64 {
				t.Fatalf("unexpected plan: %+v", p)
			}
			if p.Ownership[p.Spec.Jobs[0].File()] != "application-extension" {
				t.Fatal("business ownership missing")
			}
			files, e := renderWorker(p)
			if e != nil {
				t.Fatal(e)
			}
			if len(files) != len(p.Files)-1 || !bytes.Contains(files["internal/jobs/registry.go"], []byte("d.Local == nil")) {
				t.Fatal("incomplete or unsafe templates")
			}
			for _, cmd := range []string{"validate", "plan"} {
				var out bytes.Buffer
				if e = run([]string{"worker", cmd}, bytes.NewReader(raw), &out, os.LookupEnv); e != nil || !json.Valid(out.Bytes()) {
					t.Fatalf("%s: %v", cmd, e)
				}
			}
		})
	}
	before, e := r.resolve(application{Schema: "ybf.application/v1", Profile: "worker", Enable: []string{"otel"}})
	if e != nil {
		t.Fatal(e)
	}
	var caps []string
	for _, c := range before.Capabilities {
		caps = append(caps, c.ID)
	}
	if !reflect.DeepEqual(caps, []string{"postgres", "durable-jobs", "http", "observe", "otel"}) {
		t.Fatal(caps)
	}
}
func TestWorkerRejectsMalformed(t *testing.T) {
	r := workerRegistry(t)
	input := string(workerFixture(t, "shipment"))
	cases := map[string]string{"truncated": "{", "duplicate keys": strings.Replace(input, `"mode": "local"`, `"mode":"local","Mode":"local"`, 1),
		"unknown":                     strings.Replace(input, `"version": 1`, `"version":1,"unexpected":2`, 1),
		"schema":                      strings.Replace(input, "ybf.worker.generator/v1", "ybf.worker.generator/v2", 1),
		"profile":                     strings.Replace(input, "worker-standalone", "worker", 1),
		"unsafe destination":          strings.Replace(input, "shipment-worker", "../shipment", 1),
		"module traversal":            strings.Replace(input, "example.com/worker-lab/shipment", "example.com/../shipment", 1),
		"version zero":                strings.Replace(input, `"version": 1`, `"version":0`, 1),
		"non-local":                   strings.Replace(input, `"local"`, `"unsafe"`, 1),
		"remote idempotent":           strings.Replace(input, `"local"`, `"idempotent"`, 1),
		"capability":                  strings.Replace(input, `"enable": []`, `"enable": ["http"]`, 1),
		"historical otel not allowed": strings.Replace(input, `"enable": []`, `"enable": ["otel"]`, 1),
		"no tenant isolation":         strings.Replace(input, `"tenantIsolation": true`, `"tenantIsolation":false`, 1),
		"pool exceeded":               strings.Replace(input, `"concurrency": 2`, `"concurrency":5`, 1),
		"no workers":                  strings.Replace(input, `"concurrency": 2`, `"concurrency":0`, 1),
		"zero pool":                   strings.Replace(input, `"maxConnections": 4`, `"maxConnections":0`, 1),
		"bad kind":                    strings.Replace(input, "shipment-summary", "../summary", 1),
		"duplicate definition":        strings.Replace(input, `"mode": "local"}]`, `"mode":"local"},{"kind":"shipment-summary","version":1,"mode":"local"}]`, 1),
		"Go identifier collision":     strings.Replace(input, `"mode": "local"}]`, `"mode":"local"},{"kind":"shipment.summary","version":1,"mode":"local"}]`, 1)}
	for k, s := range cases {
		t.Run(k, func(t *testing.T) {
			if _, e := planWorker(r, strings.NewReader(s)); e == nil {
				t.Fatal("potentially ambiguous declaration was accepted")
			}
		})
	}
}
func TestWorkerUnsafeTargets(t *testing.T) {
	r := workerRegistry(t)
	p, e := planWorker(r, bytes.NewReader(workerFixture(t, "shipment")))
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, e = generateWorker(ctx, p, root, root); e == nil {
		t.Fatal("cancelled generation ran")
	}
	actual := filepath.Join(root, p.Destination)
	if _, e = generateWorker(context.Background(), p, root, root); e == nil {
		t.Fatal("missing proxy accepted")
	}
	if _, e = os.Lstat(actual); !os.IsNotExist(e) {
		t.Fatal("failed generation created destination")
	}
	if e = os.Symlink(t.TempDir(), actual); e != nil {
		t.Fatal(e)
	}
	if _, e = generateWorker(context.Background(), p, root, root); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Remove(actual); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(actual, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = generateWorker(context.Background(), p, root, root); e == nil || !strings.Contains(e.Error(), "already exists") {
		t.Fatal("existing empty target incorrectly accepted")
	}
}

func TestWorkerR1NormalizationAndOwnership(t *testing.T) {
	r := workerRegistry(t)
	raw := workerFixture(t, "shipment-r1")
	p, e := planWorker(r, bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	var spec workerSpec
	if e = decode(bytes.NewReader(raw), &spec); e != nil {
		t.Fatal(e)
	}
	for i, j := 0, len(spec.Jobs)-1; i < j; i, j = i+1, j-1 {
		spec.Jobs[i], spec.Jobs[j] = spec.Jobs[j], spec.Jobs[i]
	}
	permuted, e := json.Marshal(spec)
	if e != nil {
		t.Fatal(e)
	}
	again, e := planWorker(r, bytes.NewReader(permuted))
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(p, again) {
		t.Fatal("plan identity changed with input order")
	}
	declared := []workerJob{{Kind: "shipment-summary", Version: 1, Mode: "local"}, {Kind: "shipment-summary", Version: 2, Mode: "local"}, {Kind: "stock-audit", Version: 1, Mode: "local"}}
	if !reflect.DeepEqual(p.Spec.Jobs, declared) || p.Ownership["internal/jobs/registry.go"] != "generator" {
		t.Fatal("normalized contract or registry ownership is wrong")
	}
	files, e := renderWorker(p)
	if e != nil {
		t.Fatal(e)
	}
	other, e := renderWorker(again)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(files, other) {
		t.Fatal("render changed after permuting intent")
	}
	for _, j := range p.Spec.Jobs {
		body := files[j.File()]
		if p.Ownership[j.File()] != "application-extension" || !bytes.Contains(body, []byte("jobCallbacks{}")) || bytes.Contains(body, []byte("postgresjobs.Definition")) {
			t.Fatalf("incorrect ownership for %s", j.Go())
		}
	}
	t.Log("F01-T09/T11/T12: equal normalized plans, digests, rendered bytes and ownership for permuted jobs")
}
