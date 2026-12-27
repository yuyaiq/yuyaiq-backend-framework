package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const backendSchema = "ybf.generator/v1"
const backendBase = "6ddbc97ba51c226da109aaf105a3d5bca4a03ebd"
const backendTree = "1d24337603ead5ece1a50b5cb734421aa94677af"
const backendGeneratorBase = "21e4a6e6cdb3c432b48ac945c8bc91fcf9ac4f00"
const backendGeneratorTree = "8c157256d30648fb0b49ebb61e88367756d1560b"
const coreModule = repo + "core"
const ogenTool = "github.com/ogen-go/ogen/cmd/ogen@v1.26.0"
const sqlcTool = "github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1"
const gooseVersion = "v3.30.2"

const (
	backendFieldsMax   = 16
	backendPropertyMax = 24
	backendStringMax   = 1024
	// The supported compact JSON worst case escapes every ASCII name byte
	// as a six-byte Unicode escape, and every string code point as a
	// twelve-byte surrogate pair. Each field adds four quotes and a colon.
	// CREATE also admits an escaped two-byte ID key and a 16-digit ID.
	backendJSONMax = backendFieldsMax*(6*backendPropertyMax+5+12*backendStringMax) +
		(6*len("id") + 3 + 16) + backendFieldsMax + 2 // separators and braces
	backendBodyLimit = backendJSONMax + 4*1024 // bounded formatting allowance
)

var backendName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}$`)
var entityName = regexp.MustCompile(fmt.Sprintf(`^[a-z][a-z0-9]{0,%d}$`, backendPropertyMax-1))
var moduleName = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+(/[a-z][a-z0-9-]*)+$`)
var authName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,29}\.[a-z][a-z0-9-]{0,29}$`)
var operations = []string{"list", "get", "create", "update", "delete"}

func safeName(s string) bool {
	if !entityName.MatchString(s) {
		return false
	}
	// Table and column identifiers are additionally prefixed and quoted.
	switch s {
	case "id", "tenant", "tenantid", "default", "select", "insert", "update", "delete", "drop", "table", "where", "limit", "order", "user", "group", "index", "schema", "create", "grant", "public", "type", "func", "package", "map", "var", "const", "struct", "null", "true", "false", "check", "unique", "distinct", "return", "encode", "decode", "validate", "union", "join", "with", "from", "into", "as", "for", "begin", "end", "and", "or", "not":
		return false
	}
	return true
}

type backendSpec struct {
	Schema          string                `json:"schema"`
	Contract        string                `json:"contract,omitempty"`
	Name            string                `json:"name"`
	Module          string                `json:"module"`
	Application     application           `json:"application"`
	TenantIsolation bool                  `json:"tenantIsolation"`
	MaxConnections  int32                 `json:"maxConnections"`
	Resources       []backendResource     `json:"resources"`
	Relationships   []backendRelationship `json:"relationships,omitempty"`
}
type backendResource struct {
	Name       string            `json:"name"`
	Fields     []backendField    `json:"fields"`
	Operations map[string]string `json:"operations"`
}
type backendField struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Required  bool   `json:"required"`
	Unique    bool   `json:"unique,omitempty"`
	MinLength *int   `json:"minLength,omitempty"`
	MaxLength *int   `json:"maxLength,omitempty"`
	Minimum   *int64 `json:"minimum,omitempty"`
	Maximum   *int64 `json:"maximum,omitempty"`
}

func (r backendResource) Go() string         { return "Resource" + title(r.Name) }
func (r backendResource) URL() string        { return "/" + r.Name }
func (r backendResource) SQL() string        { return `"app"."entity_` + r.Name + `"` }
func (r backendResource) Has(op string) bool { return r.Operations[op] != "" }
func (f backendField) Go() string            { return "Field" + title(f.Name) }
func (f backendField) SQL() string           { return `"f_` + f.Name + `"` }
func (f backendField) Opt() string {
	switch f.Type {
	case "integer":
		return "Int64"
	case "boolean":
		return "Bool"
	default:
		return "String"
	}
}
func title(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func readBackend(r registry, in io.Reader) (backendSpec, plan, error) {
	var s backendSpec
	var p plan
	var raw json.RawMessage
	if err := decode(in, &raw); err != nil {
		return s, p, err
	}
	if err := decode(bytes.NewReader(raw), &s); err != nil {
		return s, p, err
	}
	if !s.Relational() {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil {
			return s, p, err
		}
		for k := range members {
			if strings.EqualFold(k, "relationships") {
				return s, p, errors.New("relationships requires " + relationalResourceContract)
			}
		}
	}
	if s.Schema != backendSchema || !s.TenantIsolation || !backendName.MatchString(s.Name) || len(s.Module) > 128 ||
		!moduleName.MatchString(s.Module) || strings.HasPrefix(s.Module, strings.TrimSuffix(repo, "/")) ||
		s.MaxConnections < 1 || s.MaxConnections > 16 || len(s.Resources) < 1 || len(s.Resources) > 8 {
		return s, p, errors.New("invalid generator schema, identity, tenant isolation or limits")
	}
	p, err := r.resolve(s.Application)
	if err != nil {
		return s, p, err
	}
	if s.Application.Profile != "postgres" {
		return s, p, errors.New("backend v1 supports the postgres profile only")
	}
	for _, c := range p.Capabilities {
		switch c.ID {
		case "postgres", "http", "observe", "otel":
		default:
			return s, p, errors.New("capability has no backend v1 composition")
		}
	}
	names, actions := map[string]bool{}, map[string]bool{}
	for i, res := range s.Resources {
		if !safeName(res.Name) || names[res.Name] || len(res.Fields) < 1 || len(res.Fields) > backendFieldsMax || len(res.Operations) < 1 {
			return s, p, fmt.Errorf("invalid or duplicate resource at index %d", i)
		}
		names[res.Name] = true
		for op, action := range res.Operations {
			if !slices.Contains(operations, op) || !authName.MatchString(action) || actions[action] {
				return s, p, fmt.Errorf("invalid operation or ambiguous authority action on resource %d", i)
			}
			actions[action] = true
		}
		fields := map[string]bool{}
		for j, f := range res.Fields {
			if !safeName(f.Name) || fields[f.Name] || !(validField(f) || s.Relational() && f.Type == "reference" && f.Required && !f.Unique && f.Minimum == nil && f.Maximum == nil && f.MinLength == nil && f.MaxLength == nil) {
				return s, p, fmt.Errorf("invalid field at resource %d field %d", i, j)
			}
			fields[f.Name] = true
		}
	}
	if err := validateConnected(s); err != nil {
		return s, p, err
	}
	if s.Relational() {
		if err := validateRelationships(s); err != nil {
			return s, p, err
		}
		s.Relationships = s.orderedRelationships()
	}
	return s, p, nil
}

func validField(f backendField) bool {
	if f.Unique && !f.Required {
		return false
	}
	switch f.Type {
	case "string":
		return f.Minimum == nil && f.Maximum == nil && f.MaxLength != nil && *f.MaxLength >= 1 && *f.MaxLength <= backendStringMax &&
			(f.MinLength == nil || *f.MinLength >= 0 && *f.MinLength <= *f.MaxLength)
	case "boolean":
		return !f.Unique && f.MinLength == nil && f.MaxLength == nil && f.Minimum == nil && f.Maximum == nil
	case "integer":
		const safeInteger int64 = 9007199254740991
		return f.MinLength == nil && f.MaxLength == nil && f.Minimum != nil && f.Maximum != nil &&
			*f.Minimum >= -safeInteger && *f.Maximum <= safeInteger && *f.Minimum <= *f.Maximum
	}
	return false
}

type backendPlan struct {
	Distribution          string            `json:"distribution,omitempty"`
	Schema                string            `json:"schema"`
	Baseline              string            `json:"baseline"`
	GeneratorBaseline     string            `json:"generator_baseline"`
	GeneratorBaselineTree string            `json:"generator_baseline_tree"`
	BaselineTree          string            `json:"baseline_tree"`
	CoreVersion           string            `json:"core_version"`
	CoreZipSHA256         string            `json:"core_zip_sha256"`
	InputSHA256           string            `json:"input_sha256"`
	Destination           string            `json:"destination"`
	Application           backendSpec       `json:"application"`
	Capabilities          []string          `json:"capabilities"`
	Dependencies          map[string]string `json:"dependencies"`
	Tools                 []string          `json:"tools"`
	Files                 []string          `json:"files"`
	PrivateModules        []backendModule   `json:"private_modules"`
	TelemetryEnv          []string          `json:"telemetry_env,omitempty"`
	GeneratedByTools      []string          `json:"generated_by_tools"`
}

func backendDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func makeBackendPlan(s backendSpec, p plan) backendPlan {
	b, _ := json.Marshal(s)
	caps := make([]string, 0, len(p.Capabilities))
	for _, c := range p.Capabilities {
		caps = append(caps, c.ID)
	}
	result := backendPlan{
		Schema: "ybf.generator.plan/v1", Baseline: backendBase, BaselineTree: backendTree, GeneratorBaseline: backendGeneratorBase, GeneratorBaselineTree: backendGeneratorTree, CoreVersion: coreVersion, CoreZipSHA256: coreZipSHA,
		InputSHA256: backendDigest(b), Destination: s.Name, Application: s, Capabilities: caps, Dependencies: backendDeps(), PrivateModules: []backendModule{coreArtifact, postgresArtifact},
		Tools:            []string{ogenTool, sqlcTool, "Go 1.27.5", "Goose " + gooseVersion},
		Files:            []string{"README.md", "app.go", "app_test.go", "business.go", "cmd/migrate/main.go", "cmd/server/authority.go", "cmd/server/main.go", "generation.json", "go.mod", "go.sum", "migrations/00001_application.sql", "migrations/migrate.go", "ogen.yaml", "openapi.json", "queries.sql", "sqlc.yaml"},
		GeneratedByTools: []string{"internal/api/*.go", "internal/db/*.go"},
	}
	if s.CRUD() {
		result.Files = append(result.Files, "crud.go")
		slices.Sort(result.Files)
	}
	if slices.Contains(caps, "otel") {
		result.Dependencies[otelModule] = otelVersion
		result.Dependencies["go.opentelemetry.io/otel"] = "v1.47.0"
		result.PrivateModules = append(result.PrivateModules, otelArtifact)
		result.Files = append(result.Files, "cmd/server/telemetry.go")
		slices.Sort(result.Files)
		result.TelemetryEnv = []string{"YBF_OTEL_SERVICE", "YBF_OTEL_VERSION", "YBF_OTEL_ENVIRONMENT", "YBF_OTEL_ENDPOINT", "YBF_OTEL_SAMPLE_RATE"}
	}
	return result
}
func backendDeps() map[string]string {
	return map[string]string{coreModule: coreVersion, postgresModule: coreVersion, "github.com/jackc/pgx/v5": "v5.13.0", "github.com/ogen-go/ogen": "v1.26.0", "github.com/pressly/goose/v3": gooseVersion}
}

func runBackend(r registry, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 1 && args[0] == "describe" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r.BackendContracts)
	}
	if len(args) != 1 && len(args) != 3 {
		return errors.New("usage: ybfctl backend describe; ybfctl backend validate|plan < spec.json; ybfctl backend generate ROOT PRIVATE_PROXY | generate-public ROOT LOCAL_CANDIDATE_PROXY | generate-release ROOT VERIFIED_PUBLIC_KIT < spec.json")
	}
	if len(args) == 1 && args[0] != "validate" && args[0] != "plan" || len(args) == 3 && args[0] != "generate" && args[0] != "generate-public" && args[0] != "generate-release" {
		return errors.New("invalid backend command or arity")
	}
	s, p, e := readBackend(r, in)
	if e != nil {
		return e
	}
	emit := func(v any) error { d := json.NewEncoder(out); d.SetIndent("", "  "); return d.Encode(v) }
	switch args[0] {
	case "validate":
		return emit(map[string]string{"schema": backendSchema, "status": "valid"})
	case "plan":
		return emit(makeBackendPlan(s, p))
	default:
		bp := makeBackendPlan(s, p)
		if args[0] == "generate-public" {
			bp, e = publicBackendPlan(bp)
			if e != nil {
				return e
			}
		}
		if args[0] == "generate-release" {
			bp, e = releaseBackendPlan(bp)
			if e != nil {
				return e
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		m, e := generateBackendContext(ctx, bp, args[1], args[2])
		if e != nil {
			return e
		}
		return emit(m)
	}
}
