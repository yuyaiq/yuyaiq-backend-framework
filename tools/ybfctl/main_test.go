package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestProfileAndContextDeterminism(t *testing.T) {
	declarations := []string{
		`{"schema":"ybf.application/v1","profile":"optional","enable":["jetstream","otel"]}`,
		`{"schema":"ybf.application/v1","profile":"optional","enable":["otel","jetstream"]}`,
	}
	var expected []byte
	for _, decl := range declarations {
		var out bytes.Buffer
		if err := run([]string{"context"}, strings.NewReader(decl), &out, func(string) (string, bool) { t.Fatal("context consulted environment"); return "", false }); err != nil {
			t.Fatal(err)
		}
		if expected != nil && !bytes.Equal(expected, out.Bytes()) {
			t.Fatal("order of opt-in selection changed context")
		}
		expected = bytes.Clone(out.Bytes())
	}
	var p plan
	if err := json.Unmarshal(expected, &p); err != nil {
		t.Fatal(err)
	}
	wanted := map[string]bool{"events": false, "postgres-outbox": false, "tls": false, "observe": false, "postgres": false}
	for _, c := range p.Capabilities {
		if _, ok := wanted[c.ID]; ok {
			wanted[c.ID] = true
		}
	}
	for name, present := range wanted {
		if !present {
			t.Fatalf("dependency not selected: %s", name)
		}
	}
}

func TestInvalidApplications(t *testing.T) {
	for _, tc := range []struct{ name, cfg string }{
		{"schema", `{"schema":"ybf.application/v2","profile":"worker"}`},
		{"unknown", `{"schema":"ybf.application/v1","profile":"unknown"}`},
		{"unknown-capability", `{"schema":"ybf.application/v1","profile":"optional","enable":["missing"]}`},
		{"incompatible", `{"schema":"ybf.application/v1","profile":"minimal","enable":["jetstream"]}`},
		{"duplicate", `{"schema":"ybf.application/v1","profile":"optional","enable":["otel","otel"]}`},
		{"duplicate-member", `{"schema":"ybf.application/v1","profile":"worker","PROFILE":"minimal"}`},
		{"unknown-member", `{"schema":"ybf.application/v1","profile":"worker","include":"/etc/passwd"}`},
		{"trailing", `{"schema":"ybf.application/v1","profile":"worker"} []`},
		{"oversized", strings.Repeat(" ", maxInput+1)},
		{"nesting", strings.Repeat("[", 18) + strings.Repeat("]", 18)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := run([]string{"context"}, strings.NewReader(tc.cfg), io.Discard, nil); err == nil {
				t.Fatal("accepted invalid declaration")
			}
		})
	}
}
func TestConfigRedaction(t *testing.T) {
	decl := `{"schema":"ybf.application/v1","profile":"enterprise-iam"}`
	ds := "postgres://synthetic:private-fragment@localhost/test"
	for _, tc := range []struct {
		name, origin, db string
		pass             bool
	}{
		{"missing", "", "", false},
		{"invalid-db", "https://iam.example.test", "secret-unsafe", false},
		{"plaintext", "http://iam.example.test", ds, false},
		{"embedded-credential", "https://bad:private-fragment@iam.example.test", ds, false},
		{"valid", "https://iam.example.test", ds, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := run([]string{"validate"}, strings.NewReader(decl), &out, func(k string) (string, bool) {
				v := map[string]string{"YBF_DATABASE_URL": tc.db, "YBF_IAM_ORIGIN": tc.origin}[k]
				return v, v != ""
			})
			if (err == nil) != tc.pass || strings.Contains(out.String(), "private-fragment") {
				t.Fatal("unexpected validation or echoed value")
			}
			if err != nil && (strings.Contains(err.Error(), "private-fragment") || strings.Contains(err.Error(), "secret-unsafe")) {
				t.Fatal("echoed secret")
			}
		})
	}
}
func TestReferenceContainment(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "outside.go"), []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "in.go"), []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("in.go", filepath.Join(base, "alias.go")); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err = verifyRef(dir, "in.go"); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"does-not-exist", "../outside.go", "/etc/passwd", "link/outside.go", "alias.go", "C:\\secret", "x/.env", "x//y"} {
		if err = verifyRef(dir, ref); err == nil {
			t.Errorf("accepted invalid reference %q", ref)
		}
	}
}
func TestAuditAndInconsistentGraph(t *testing.T) {
	dir, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var r registry
	if err = decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	if err = r.audit(dir); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(registry)
	}{
		{"missing", func(x registry) { x.Capabilities[0].References = []string{"missing.go"} }},
		{"module", func(x registry) { x.Capabilities[0].Module = repo + "missing" }},
		{"symbol", func(x registry) { x.Capabilities[0].Contract.Symbol = "NotExportedHere" }},
		{"cycle", func(x registry) { x.Capabilities[0].Requires = []string{"observe"} }},
		{"unknown-dep", func(x registry) { x.Capabilities[0].Requires = []string{"not-declared"} }},
		{"inconsistent-setting", func(x registry) { x.Profiles[1].Configuration = []setting{{Key: "YBF_DATABASE_URL", Kind: "present"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var copy registry
			if err = decode(bytes.NewReader(catalog), &copy); err != nil {
				t.Fatal(err)
			}
			tc.mutate(copy)
			if err = copy.audit(dir); err == nil {
				t.Fatal("bad module, reference or dependency graph accepted")
			}
		})
	}
}

func TestWorkerContextQueueCompatibility(t *testing.T) {
	const decl = `{"schema":"ybf.application/v1","profile":"worker","enable":[]}`
	var a, b bytes.Buffer
	for _, dst := range []*bytes.Buffer{&a, &b} {
		if err := run([]string{"context"}, strings.NewReader(decl), dst, nil); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("worker context is not deterministic")
	}
	var got plan
	if err := json.Unmarshal(a.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range got.Capabilities {
		if c.ID != "durable-jobs" {
			continue
		}
		for _, clause := range []string{
			"effective PostgreSQL queue and tenant, not by Kind or Version",
			"must support all definitions and versions",
			"Isolate incompatible definitions in separate PostgreSQL queues",
			"different pools, logins or worker names alone do not isolate a shared table and tenant",
			"pending, recoverable or rerunnable jobs",
			"Shipment Summary registers only its own definition",
			"Static validation does not guarantee runtime queue compatibility",
		} {
			if !strings.Contains(c.Lifecycle, clause) {
				t.Errorf("durable jobs lifecycle omits %q", clause)
			}
		}
		return
	}
	t.Fatal("worker context does not describe durable jobs")
}

// The inbound-only profile must not select the legacy transactional locks.
func TestAPISecureProfileModuleBoundary(t *testing.T) {
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		enable   []string
		expected []string
	}{
		{nil, []string{repo + "core"}},
		{[]string{"http-security-provider"}, []string{repo + "adapters/httpsecurity", repo + "core"}},
	} {
		p, err := r.resolve(application{Schema: "ybf.application/v1", Profile: "api-secure", Enable: tc.enable})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(p.Modules, tc.expected) {
			t.Fatalf("modules = %v, want %v", p.Modules, tc.expected)
		}
	}
	for _, cap := range []string{"postgres", "durable-jobs", "openbao", "valkey"} {
		if _, err := r.resolve(application{Schema: "ybf.application/v1", Profile: "api-secure", Enable: []string{cap}}); err == nil {
			t.Fatalf("unexpected capability %q", cap)
		}
	}
}

// Each generator profile must pin its precise local module closure.
func TestCandidateGeneratorLocksPinModularArtifactClosure(t *testing.T) {
	for _, item := range []struct {
		mod, sum string
		read     func(string) ([]byte, error)
		pins     []backendModule
		otel     bool
	}{
		{"backend-templates/gomod.lock", "backend-templates/gosum.lock", backendTemplates.ReadFile, []backendModule{coreArtifact, postgresArtifact}, false},
		{"backend-templates/otel-gomod.lock", "backend-templates/otel-gosum.lock", backendTemplates.ReadFile, []backendModule{coreArtifact, postgresArtifact, otelArtifact}, true},
		{"worker-templates/base.mod.tmpl", "worker-templates/base.sum.tmpl", workerTemplates.ReadFile, []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact}, false},
		{"worker-templates/otel.mod.tmpl", "worker-templates/otel.sum.tmpl", workerTemplates.ReadFile, []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact, otelArtifact}, true},
	} {
		m, err := item.read(item.mod)
		if err != nil {
			t.Fatal(err)
		}
		s, err := item.read(item.sum)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(m), "replace ") || strings.Contains(string(m), otelModule) != item.otel {
			t.Fatalf("%s violates the profile boundary", item.mod)
		}
		for _, pin := range item.pins {
			key := pin.Path + " " + pin.Version
			if !strings.Contains(string(m), key) || !strings.Contains(string(s), key+" "+pin.Sum+"\n") ||
				!strings.Contains(string(s), key+"/go.mod "+pin.ModSum+"\n") {
				t.Fatalf("%s: missing exact sums for %s", item.mod, pin.Path)
			}
		}
	}
}

func TestEnterpriseOpenAPIExplicitSelection(t *testing.T) {
	var r registry
	if err := json.Unmarshal(catalog, &r); err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"api-basic", "api-secure"} {
		for _, enable := range []bool{false, true} {
			a := application{Schema: "ybf.application/v1", Profile: profile}
			if enable {
				a.Enable = []string{"openapi-enterprise"}
			}
			p, err := r.resolve(a)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, c := range p.Capabilities {
				if c.ID == "openapi-enterprise" {
					found = true
				}
				if c.ID == "openapi-contract-verification" {
					t.Fatal("build tool was selected into application")
				}
			}
			if found != enable {
				t.Fatalf("profile %s did not preserve optional selection", profile)
			}
		}
	}
	if _, err := r.resolve(application{Schema: "ybf.application/v1", Profile: "worker-standalone", Enable: []string{"openapi-enterprise"}}); err == nil {
		t.Fatal("worker unexpectedly selected OpenAPI")
	}
}

func TestAuditCapabilitiesExplicitSelection(t *testing.T) {
	var r registry
	if err := json.Unmarshal(catalog, &r); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"api-basic", "api-secure", "postgres"} {
		for _, option := range []string{"", "durable-audit", "durable-audit-postgres"} {
			a := application{Schema: "ybf.application/v1", Profile: p}
			if option != "" {
				a.Enable = []string{option}
			}
			plan, err := r.resolve(a)
			if err != nil {
				t.Fatal(err)
			}
			selected := map[string]bool{}
			for _, c := range plan.Capabilities {
				selected[c.ID] = true
			}
			if selected["durable-audit"] != (option != "") || selected["durable-audit-postgres"] != (option == "durable-audit-postgres") || selected["postgres"] != (p == "postgres" || option == "durable-audit-postgres") {
				t.Fatal(p, option, selected)
			}
			for _, excluded := range []string{"openbao", "otel", "openapi-enterprise", "postgres-outbox"} {
				if selected[excluded] {
					t.Fatal(p, excluded)
				}
			}
		}
	}
	if _, err := r.resolve(application{Schema: "ybf.application/v1", Profile: "minimal", Enable: []string{"durable-audit-postgres"}}); err == nil {
		t.Fatal("unexpected selection in minimal")
	}
}

func TestGrantCustodyOptIn(t *testing.T) {
	var r registry
	if e := json.Unmarshal(catalog, &r); e != nil {
		t.Fatal(e)
	}
	for _, option := range []string{"", "oauth-grant-custody", "oauth-grant-postgres"} {
		a := application{Schema: "ybf.application/v1", Profile: "api-secure"}
		if option != "" {
			a.Enable = []string{option}
		}
		p, e := r.resolve(a)
		if e != nil {
			t.Fatal(e)
		}
		selected := map[string]bool{}
		for _, x := range p.Capabilities {
			selected[x.ID] = true
		}
		if selected["oauth-grant-custody"] != (option != "") || selected["oauth-grant-postgres"] != (option == "oauth-grant-postgres") || selected["postgres"] != (option == "oauth-grant-postgres") || selected["openbao"] || selected["otel"] {
			t.Fatal(option, selected)
		}
	}
}
