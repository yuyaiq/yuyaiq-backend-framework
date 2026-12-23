package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPublicSimulationLocks(t *testing.T) {
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	s, p, err := readBackend(r, strings.NewReader(sampleSpec(t)))
	if err != nil {
		t.Fatal(err)
	}
	old := makeBackendPlan(s, p)
	priv, err := renderBackend(old)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := publicBackendPlan(makeBackendPlan(s, p))
	if err != nil {
		t.Fatal(err)
	}
	files, err := renderBackend(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(priv["go.mod"], []byte("v0.1.0")) || !bytes.Contains(files["go.mod"], []byte("v0.1.1-preview.1")) {
		t.Fatal("lock separation")
	}
	if err := pinsPrivateSums(files["go.sum"], pub.PrivateModules); err != nil {
		t.Fatal(err)
	}
	if err := pinsPrivateSums(priv["go.sum"], old.PrivateModules); err != nil {
		t.Fatal(err)
	}
	p2, err := planWorker(r, bytes.NewReader(workerFixture(t, "shipment")))
	if err != nil {
		t.Fatal(err)
	}
	w, err := publicWorkerPlan(p2)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := renderWorker(w)
	if err != nil {
		t.Fatal(err)
	}
	if err := pinsPrivateSums(wf["go.sum"], w.PrivateModules); err != nil {
		t.Fatal(err)
	}
}
func TestPublicSimulationInfo(t *testing.T) {
	m := publicPins[coreModule]
	good, _ := json.Marshal(struct{ Version, Time string }{m.Version, m.InfoTime})
	if _, err := sealedModuleInfo(m, good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.Replace(string(good), m.Version, "v9.9.9", 1), strings.Replace(string(good), m.InfoTime, "2000-01-01T00:00:00Z", 1), strings.TrimSuffix(string(good), "}") + ",\"Origin\":{}}", strings.TrimSuffix(string(good), "}") + ",\"Version\":\"v9.9.9\"}"} {
		if _, err := sealedModuleInfo(m, []byte(bad)); err == nil {
			t.Fatal("invalid metadata accepted")
		}
	}
}
