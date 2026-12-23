package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"
)

const workerSchema = "ybf.worker.generator/v1"
const workerPlanSchema = "ybf.worker.generator.plan/v1"
const workerManifestSchema = "ybf.worker.generator.manifest/v1"
const workerProfile = "worker-standalone"
const workerBaseline = backendBase
const workerBaselineTree = backendTree
const workerJobLimit = 128

//go:embed worker-templates/*
var workerTemplates embed.FS

var workerKind = regexp.MustCompile(`^[a-z][a-z0-9]*([._-][a-z0-9]+)*$`)

type workerSpec struct {
	Schema          string      `json:"schema"`
	Name            string      `json:"name"`
	Module          string      `json:"module"`
	Application     application `json:"application"`
	TenantIsolation bool        `json:"tenantIsolation"`
	MaxConnections  int32       `json:"maxConnections"`
	Concurrency     int         `json:"concurrency"`
	Jobs            []workerJob `json:"jobs"`
}
type workerJob struct {
	Kind    string `json:"kind"`
	Version int32  `json:"version"`
	Mode    string `json:"mode"`
}

func (j workerJob) Go() string {
	parts := strings.FieldsFunc(j.Kind, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	for i, s := range parts {
		parts[i] = title(s)
	}
	return "Job" + strings.Join(parts, "") + "V" + strconv.FormatInt(int64(j.Version), 10)
}
func (j workerJob) File() string { return "internal/jobs/" + strings.ToLower(j.Go()) + ".go" }

type workerPlan struct {
	Distribution       string            `json:"distribution,omitempty"`
	Schema             string            `json:"schema"`
	Baseline           string            `json:"generator_baseline"`
	BaselineTree       string            `json:"generator_baseline_tree"`
	InputSHA           string            `json:"input_sha256"`
	Spec               workerSpec        `json:"intent"`
	Destination        string            `json:"destination"`
	Capabilities       []string          `json:"capabilities"`
	PrivateModules     []backendModule   `json:"private_modules"`
	Dependencies       map[string]string `json:"dependencies"`
	Files              []string          `json:"files"`
	Ownership          map[string]string `json:"ownership"`
	QueueCompatibility string            `json:"queue_compatibility"`
	Tools              []string          `json:"tools"`
}
type workerFile struct {
	backendFile
	Mode string `json:"mode"`
}
type workerManifest struct {
	Schema string       `json:"schema"`
	Plan   workerPlan   `json:"plan"`
	Files  []workerFile `json:"files"`
}

func planWorker(r registry, in io.Reader) (workerPlan, error) {
	var s workerSpec
	if e := decode(in, &s); e != nil {
		return workerPlan{}, e
	}
	if s.Schema != workerSchema || !s.TenantIsolation || s.Application.Profile != workerProfile ||
		!backendName.MatchString(s.Name) || len(s.Module) > 128 || !moduleName.MatchString(s.Module) ||
		strings.HasPrefix(s.Module, strings.TrimSuffix(repo, "/")) || s.MaxConnections < 1 || s.MaxConnections > 16 ||
		s.Concurrency < 1 || s.Concurrency > int(s.MaxConnections) || len(s.Jobs) < 1 || len(s.Jobs) > workerJobLimit {
		return workerPlan{}, errors.New("invalid worker schema, profile, identity, tenant isolation or limits")
	}
	resolved, e := r.resolve(s.Application)
	if e != nil {
		return workerPlan{}, e
	}
	p := workerPlan{Schema: workerPlanSchema, Baseline: workerBaseline, BaselineTree: workerBaselineTree,
		Destination: s.Name, PrivateModules: []backendModule{coreArtifact, postgresArtifact, postgresJobsArtifact},
		Dependencies: map[string]string{coreModule: coreVersion, postgresModule: coreVersion, postgresJobsModule: coreVersion, "github.com/jackc/pgx/v5": "v5.13.0"},
		Files:        []string{"README.md", "cmd/schema/main.go", "cmd/worker/main.go", "go.mod", "go.sum", "generation.json", "internal/app/app.go", "internal/app/telemetry.go", "internal/jobs/registry.go"},
		Ownership:    map[string]string{}, Tools: []string{"Go 1.27.5"},
		QueueCompatibility: "DECLARED_ONLY: all workers sharing the effective PostgreSQL queue and tenant must support every pending, recoverable or runnable Kind and Version. Separate incompatible workloads into different effective queues. Names, pools and logins alone are not isolation."}
	for _, c := range resolved.Capabilities {
		switch c.ID {
		case "postgres", "durable-jobs":
		case "otel-jobs":
			p.PrivateModules = append(p.PrivateModules, otelArtifact)
			p.Dependencies[otelModule] = otelVersion
		default:
			return workerPlan{}, errors.New("capability has no standalone worker composition")
		}
		p.Capabilities = append(p.Capabilities, c.ID)
	}
	slices.Sort(p.Capabilities)
	if !slices.Contains(p.Capabilities, "postgres") || !slices.Contains(p.Capabilities, "durable-jobs") {
		return workerPlan{}, errors.New("worker catalog missing durable PostgreSQL requirements")
	}
	s.Application.Enable = append([]string{}, s.Application.Enable...)
	slices.Sort(s.Application.Enable)
	seen := map[string]bool{}
	for i, j := range s.Jobs {
		if len(j.Kind) > 64 || !workerKind.MatchString(j.Kind) || j.Version < 1 || j.Mode != "local" || seen[j.File()] {
			return workerPlan{}, fmt.Errorf("invalid job, unsupported mode, duplicate or generated identifier collision at index %d", i)
		}
		seen[j.File()] = true
		p.Files = append(p.Files, j.File())
		p.Ownership[j.File()] = "application-extension"
	}
	slices.SortFunc(s.Jobs, func(a, b workerJob) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.Version < b.Version {
			return -1
		}
		if a.Version > b.Version {
			return 1
		}
		return 0
	})
	slices.Sort(p.Files)
	for _, f := range p.Files {
		if p.Ownership[f] == "" {
			p.Ownership[f] = "generator"
		}
	}
	p.Spec = s
	input, e := json.Marshal(s)
	if e != nil {
		return workerPlan{}, e
	}
	p.InputSHA = backendDigest(input)
	return p, nil
}

func runWorker(r registry, args []string, in io.Reader, out io.Writer) error {
	if len(args) != 1 && len(args) != 3 {
		return errors.New("usage: ybfctl worker validate | plan | generate ROOT PRIVATE_PROXY | generate-public ROOT LOCAL_CANDIDATE_PROXY | generate-release ROOT VERIFIED_PUBLIC_KIT")
	}
	p, e := planWorker(r, in)
	if e != nil {
		return e
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	switch args[0] {
	case "validate":
		if len(args) == 1 {
			return enc.Encode(struct {
				Schema   string `json:"schema"`
				InputSHA string `json:"input_sha256"`
				Valid    bool   `json:"valid"`
			}{workerSchema, p.InputSHA, true})
		}
	case "plan":
		if len(args) == 1 {
			return enc.Encode(p)
		}
	case "generate", "generate-public", "generate-release":
		if len(args) == 3 {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if args[0] == "generate-public" {
				p, e = publicWorkerPlan(p)
				if e != nil {
					return e
				}
			}
			if args[0] == "generate-release" {
				p, e = releaseWorkerPlan(p)
				if e != nil {
					return e
				}
			}
			m, e := generateWorker(ctx, p, args[1], args[2])
			if e != nil {
				return e
			}
			return enc.Encode(m)
		}
	}
	return errors.New("usage: ybfctl worker validate | plan | generate ROOT PRIVATE_PROXY | generate-public ROOT LOCAL_CANDIDATE_PROXY | generate-release ROOT VERIFIED_PUBLIC_KIT")
}
func workerRender(name string, data any) ([]byte, error) {
	raw, e := workerTemplates.ReadFile("worker-templates/" + name)
	if e != nil {
		return nil, e
	}
	tmpl, e := template.New(name).Funcs(template.FuncMap{"quote": strconv.Quote}).Option("missingkey=error").Parse(string(raw))
	if e != nil {
		return nil, e
	}
	var b bytes.Buffer
	if e = tmpl.Execute(&b, data); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
func renderWorker(p workerPlan) (map[string][]byte, error) {
	profile := "base"
	if slices.Contains(p.Capabilities, "otel-jobs") {
		profile = "otel"
	}
	call := map[string]string{"README.md": "README.md.tmpl", "cmd/schema/main.go": "schema.go.tmpl", "cmd/worker/main.go": "main.go.tmpl", "internal/app/app.go": "app.go.tmpl",
		"internal/app/telemetry.go": "telemetry-" + profile + ".go.tmpl", "internal/jobs/registry.go": "registry.go.tmpl", "go.mod": profile + ".mod.tmpl", "go.sum": profile + ".sum.tmpl"}
	result := map[string][]byte{}
	add := func(path, t string, d any) error {
		b, e := workerRender(t, d)
		if e != nil {
			return e
		}
		if strings.HasSuffix(path, ".go") {
			b, e = format.Source(b)
			if e != nil {
				return e
			}
		}
		result[path] = b
		return nil
	}
	for path, t := range call {
		if e := add(path, t, p); e != nil {
			return nil, e
		}
	}
	for _, j := range p.Spec.Jobs {
		if e := add(j.File(), "job.go.tmpl", j); e != nil {
			return nil, e
		}
	}
	if p.Distribution == publicSimulation || p.Distribution == publicRelease {
		if err := publicLocks(result, p.PrivateModules); err != nil {
			return nil, err
		}
	}
	return result, nil
}
func generateWorker(parent context.Context, p workerPlan, rootName, proxyName string) (m workerManifest, err error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Minute)
	defer cancel()
	if e := ctx.Err(); e != nil {
		return m, e
	}
	absolute, e := filepath.Abs(rootName)
	if e != nil {
		return m, errors.New("invalid output root")
	}
	canonical, e := filepath.EvalSymlinks(absolute)
	if e != nil || absolute != canonical {
		return m, errors.New("use a private, non-symlink output root")
	}
	rootName = absolute
	fi, e := os.Lstat(rootName)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return m, errors.New("use a private, non-symlink output root")
	}
	root, e := os.OpenRoot(rootName)
	if e != nil {
		return m, errors.New("invalid output root")
	}
	defer root.Close()
	stable, e := root.Stat(".")
	if e != nil || !os.SameFile(stable, fi) {
		return m, errors.New("output root replaced")
	}
	old, e := backendDestination(root, p.Destination, false)
	if e != nil {
		return m, e
	}
	if old != nil {
		old.Close()
		return m, errors.New("destination already exists")
	}
	stage, e := os.MkdirTemp("", "uag-004a-")
	if e != nil {
		return m, e
	}
	defer os.RemoveAll(stage)
	proxy := filepath.Join(stage, "proxy")
	if e = copyBackendProxy(proxyName, proxy, p.PrivateModules); e != nil {
		return m, e
	}
	run, e := pinnedGenerationTool(proxy, p.PrivateModules, false)
	if e != nil {
		return m, e
	}
	files, e := renderWorker(p)
	if e != nil {
		return m, e
	}
	source := filepath.Join(stage, "source")
	for path, b := range files {
		if e = writeBackendFile(source, path, b); e != nil {
			return m, e
		}
	}
	for _, args := range [][]string{{"mod", "tidy"}, {"mod", "verify"}, {"test", "-buildvcs=false", "-mod=readonly", "-run", "^$", "./..."}} {
		if e = run(ctx, source, args...); e != nil {
			return m, e
		}
	}
	for _, name := range []string{"go.mod", "go.sum"} {
		b, e := os.ReadFile(filepath.Join(source, name))
		if e != nil || !bytes.Equal(files[name], b) {
			return m, errors.New("resolved worker lock is not the approved lock")
		}
	}
	for _, pin := range p.PrivateModules {
		sum := strings.Split(string(files["go.sum"]), "\n")
		key := pin.Path + " " + pin.Version
		if !slices.Contains(sum, key+" "+pin.Sum) || !slices.Contains(sum, key+"/go.mod "+pin.ModSum) {
			return m, errors.New("private module lock mismatch")
		}
	}
	m = workerManifest{Schema: workerManifestSchema, Plan: p}
	for _, name := range orderedFiles(files) {
		b := files[name]
		m.Files = append(m.Files, workerFile{backendFile: backendFile{Path: name, SHA256: backendDigest(b), Bytes: len(b), Ownership: p.Ownership[name]}, Mode: "0600"})
	}
	b, e := json.MarshalIndent(m, "", "  ")
	if e != nil {
		return m, e
	}
	if e = ctx.Err(); e != nil {
		return m, e
	}
	// Reserve the name exclusively. An empty pre-existing directory is not an output.
	if e = root.Mkdir(p.Destination, 0700); e != nil {
		return m, errors.New("could not reserve a new output directory")
	}
	out, e := backendDestination(root, p.Destination, false)
	if e != nil || out == nil {
		return m, errors.New("could not anchor new output directory")
	}
	defer out.Close()
	if e = publishGeneratedFiles(out, files, orderedFiles(files)); e != nil {
		return m, fmt.Errorf("publish interrupted; incomplete destination preserved: %w", e)
	}
	if e = ctx.Err(); e != nil {
		return m, errors.New("publish cancelled before completion; incomplete destination preserved")
	}
	if e = publishGeneratedFiles(out, map[string][]byte{"generation.json": append(b, '\n')}, []string{"generation.json"}); e != nil {
		return m, fmt.Errorf("manifest publication failed: %w", e)
	}
	return m, nil
}
