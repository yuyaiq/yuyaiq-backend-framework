package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestPublicXNetSecurityLockSeparation(t *testing.T) {
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"supplier.json", "supplier-otel.json"} {
		raw, e := os.ReadFile("backend-fixtures/" + name)
		if e != nil {
			t.Fatal(e)
		}
		s, p, e := readBackend(r, bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		priv, e := renderBackend(makeBackendPlan(s, p))
		if e != nil {
			t.Fatal(e)
		}
		pp, e := publicBackendPlan(makeBackendPlan(s, p))
		if e != nil {
			t.Fatal(e)
		}
		pub, e := renderBackend(pp)
		if e != nil {
			t.Fatal(e)
		}
		if !strings.Contains(string(priv["go.mod"]), "golang.org/x/net v0.63.0") || !strings.Contains(string(pub["go.mod"]), "golang.org/x/net v0.64.0") || strings.Contains(string(pub["go.sum"]), "golang.org/x/net v0.63.0") {
			t.Fatal("backend mode lock separation")
		}
	}
	for _, name := range []string{"shipment", "inventory"} {
		p, e := planWorker(r, bytes.NewReader(workerFixture(t, name)))
		if e != nil {
			t.Fatal(e)
		}
		priv, e := renderWorker(p)
		if e != nil {
			t.Fatal(e)
		}
		p, e = planWorker(r, bytes.NewReader(workerFixture(t, name)))
		if e != nil {
			t.Fatal(e)
		}
		pp, e := publicWorkerPlan(p)
		if e != nil {
			t.Fatal(e)
		}
		pub, e := renderWorker(pp)
		if e != nil {
			t.Fatal(e)
		}
		if name == "inventory" && (!strings.Contains(string(priv["go.mod"]), "golang.org/x/net v0.63.0") || !strings.Contains(string(pub["go.mod"]), "golang.org/x/net v0.64.0") || strings.Contains(string(pub["go.sum"]), "golang.org/x/net v0.63.0")) {
			t.Fatal("worker mode lock separation")
		}
		if name == "shipment" && strings.Contains(string(pub["go.mod"]), "golang.org/x/net") {
			t.Fatal("irrelevant dependency added to base worker")
		}
	}
}
