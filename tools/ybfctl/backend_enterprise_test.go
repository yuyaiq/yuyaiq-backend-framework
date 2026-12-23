package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestBackendEnterpriseComposition(t *testing.T) {
	var r registry
	if e := decode(bytes.NewReader(catalog), &r); e != nil {
		t.Fatal(e)
	}
	spec := sampleSpec(t)
	for _, capability := range []string{"", "observe", "otel", "valkey", "tls"} {
		t.Run(capability, func(t *testing.T) {
			enable := "[]"
			if capability != "" {
				enable = "[\"" + capability + "\"]"
			}
			s, p, e := readBackend(r, strings.NewReader(strings.Replace(spec, `"enable":[]`, `"enable":`+enable, 1)))
			if capability == "valkey" || capability == "tls" {
				if e == nil || !strings.Contains(e.Error(), "no backend v1 composition") {
					t.Fatalf("incompatible selection: %v", e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			plan := makeBackendPlan(s, p)
			f, e := renderBackend(plan)
			if e != nil {
				t.Fatal(e)
			}
			for _, want := range []string{"http", "postgres"} {
				if !slices.Contains(plan.Capabilities, want) {
					t.Fatal(plan.Capabilities)
				}
			}
			if capability == "otel" {
				if !slices.Contains(plan.Capabilities, "observe") || len(plan.PrivateModules) != 3 || plan.PrivateModules[2] != otelArtifact || !bytes.Contains(f["go.mod"], []byte(otelModule)) || !bytes.Contains(f["app.go"], []byte("o.Telemetry.Start")) || f["cmd/server/telemetry.go"] == nil {
					t.Fatal("incomplete OTel composition")
				}
			} else {
				if len(plan.PrivateModules) != 2 || bytes.Contains(f["go.mod"], []byte(otelModule)) || bytes.Contains(f["app.go"], []byte("o.Telemetry.Start")) || f["cmd/server/telemetry.go"] != nil {
					t.Fatal("OTel leaked into optional-off composition")
				}
			}
			if !bytes.Contains(f["app.go"], []byte("http.MaxBytesReader")) {
				t.Fatal("body limiter lost")
			}
		})
	}
}

func TestPrivateModuleProxySelection(t *testing.T) {
	src := os.Getenv("UAG_TEST_MODULE_PROXY")
	if src == "" {
		t.Skip("supply approved private proxy")
	}
	dst := t.TempDir()
	if e := copyBackendProxy(src, dst, []backendModule{coreArtifact}); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(dst + "/" + otelModule); !os.IsNotExist(e) {
		t.Fatal("unselected artifact copied")
	}
	if e := copyBackendProxy(src, dst, []backendModule{coreArtifact, otelArtifact}); e != nil {
		t.Fatal(e)
	}
	bad := otelArtifact
	bad.ZipSHA = coreZipSHA
	if e := copyBackendProxy(src, t.TempDir(), []backendModule{bad}); e == nil {
		t.Fatal("artifact substitution accepted")
	}
}
