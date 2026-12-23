// ybfctl describes and checks build-time YBF composition. It has no runtime SDK.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed catalog.json
var catalog []byte

const repo = "github.com/yuyaiq/yuyaiq-backend-framework/"
const maxInput = 64 << 10

var id = regexp.MustCompile(`^[a-z][a-z0-9-]{0,47}$`)
var key = regexp.MustCompile(`^YBF_[A-Z][A-Z0-9_]{0,60}$`)

type setting struct {
	Key    string `json:"key"`
	Kind   string `json:"kind"`
	Secret bool   `json:"secret,omitempty"`
}
type contract struct {
	File   string `json:"file"`
	Symbol string `json:"symbol"`
}

type capability struct {
	Contract      contract  `json:"contract"`
	ID            string    `json:"id"`
	Module        string    `json:"module"`
	Requires      []string  `json:"requires"`
	References    []string  `json:"references"`
	Configuration []setting `json:"configuration"`
	Security      string    `json:"security"`
	Lifecycle     string    `json:"lifecycle"`
}
type profile struct {
	ID            string    `json:"id"`
	Requires      []string  `json:"requires"`
	Optional      []string  `json:"optional"`
	Configuration []setting `json:"configuration"`
	References    []string  `json:"references"`
}
type registry struct {
	Schema           string                `json:"schema"`
	Capabilities     []capability          `json:"capabilities"`
	Profiles         []profile             `json:"profiles"`
	BackendContracts []backendContractInfo `json:"backendContracts,omitempty"`
}
type application struct {
	Schema  string   `json:"schema"`
	Profile string   `json:"profile"`
	Enable  []string `json:"enable"`
}
type plan struct {
	Schema                string       `json:"schema"`
	Profile               profile      `json:"profile"`
	Capabilities          []capability `json:"capabilities"`
	Modules               []string     `json:"modules"`
	RequiredConfiguration []setting    `json:"required_configuration"`
}

// Reject ambiguities before strict typed decoding. Bound size and nesting even
// for non-trusted application declarations read from stdin.
func decode(r io.Reader, dst any) error {
	b, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil || len(b) > maxInput {
		return errors.New("unreadable or oversized JSON")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 16 {
			return errors.New("JSON nesting limit exceeded")
		}
		t, e := d.Token()
		if e != nil {
			return e
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				v, e := d.Token()
				if e != nil {
					return e
				}
				k, ok := v.(string)
				if !ok || seen[strings.ToLower(k)] {
					return errors.New("duplicate or invalid JSON member")
				}
				seen[strings.ToLower(k)] = true
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		case json.Delim('['):
			for d.More() {
				if e = walk(depth + 1); e != nil {
					return e
				}
			}
		default:
			return nil
		}
		_, e = d.Token()
		return e
	}
	if walk(0) != nil {
		return errors.New("invalid or ambiguous JSON")
	}
	if _, e := d.Token(); e != io.EOF {
		return errors.New("trailing JSON input")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return errors.New("unknown or invalid JSON fields")
	}
	return nil
}

func (r registry) lookup(id string) (capability, bool) {
	for _, c := range r.Capabilities {
		if c.ID == id {
			return c, true
		}
	}
	return capability{}, false
}

func unique(ids []string) bool {
	seen := map[string]bool{}
	for _, name := range ids {
		if !id.MatchString(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func (r registry) resolve(a application) (plan, error) {
	p := plan{Schema: r.Schema}
	if a.Schema != "ybf.application/v1" {
		return p, errors.New("unsupported application schema")
	}
	for _, v := range r.Profiles {
		if v.ID == a.Profile {
			p.Profile = v
			break
		}
	}
	if p.Profile.ID == "" {
		return p, errors.New("unknown profile")
	}
	if !unique(a.Enable) {
		return p, errors.New("invalid or duplicate enabled capability")
	}
	selected := map[string]bool{}
	for _, name := range p.Profile.Requires {
		selected[name] = true
	}
	for _, name := range a.Enable {
		if !slices.Contains(p.Profile.Optional, name) {
			return p, errors.New("unknown or incompatible optional capability")
		}
		selected[name] = true
	}
	root := make([]string, 0, len(selected))
	for name := range selected {
		root = append(root, name)
	}
	slices.Sort(root)
	visiting := map[string]bool{}
	seen := map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if visiting[name] {
			return errors.New("capability dependency cycle")
		}
		if seen[name] {
			return nil
		}
		c, ok := r.lookup(name)
		if !ok {
			return errors.New("unknown capability dependency")
		}
		visiting[name] = true
		for _, dep := range c.Requires {
			if err := visit(dep); err != nil {
				return err
			}
		}
		visiting[name] = false
		seen[name] = true
		p.Capabilities = append(p.Capabilities, c)
		return nil
	}
	for _, name := range root {
		if err := visit(name); err != nil {
			return p, err
		}
	}
	settings := map[string]setting{}
	modules := map[string]bool{}
	add := func(cfg []setting) error {
		for _, s := range cfg {
			if prev, ok := settings[s.Key]; ok && prev != s {
				return errors.New("inconsistent configuration contract")
			}
			settings[s.Key] = s
		}
		return nil
	}
	if err := add(p.Profile.Configuration); err != nil {
		return p, err
	}
	for _, c := range p.Capabilities {
		if err := add(c.Configuration); err != nil {
			return p, err
		}
		if !modules[c.Module] {
			p.Modules = append(p.Modules, c.Module)
			modules[c.Module] = true
		}
	}
	for _, s := range settings {
		p.RequiredConfiguration = append(p.RequiredConfiguration, s)
	}
	slices.Sort(p.Modules)
	slices.SortFunc(p.RequiredConfiguration, func(a, b setting) int { return strings.Compare(a.Key, b.Key) })
	return p, nil
}

func validRef(p string) bool {
	return p != "." && fs.ValidPath(p) && !strings.ContainsAny(p, `\:`) &&
		!strings.Contains(p, "//") && !slices.ContainsFunc(strings.Split(p, "/"), func(s string) bool { return strings.HasPrefix(s, ".") })
}
func verifyRef(root *os.Root, p string) error {
	if !validRef(p) {
		return errors.New("invalid repository reference")
	}
	names := strings.Split(p, "/")
	for i := range names {
		n := strings.Join(names[:i+1], "/")
		fi, e := root.Lstat(n)
		if e != nil || i < len(names)-1 && !fi.IsDir() || i == len(names)-1 && !fi.Mode().IsRegular() {
			return fmt.Errorf("missing or nonregular reference: %s", p)
		}
	}
	return nil
}

func verifyContract(root *os.Root, module string, c contract) error {
	if !strings.HasPrefix(c.File, module+"/") || !strings.HasSuffix(c.File, ".go") ||
		!token.IsIdentifier(c.Symbol) || !ast.IsExported(c.Symbol) {
		return errors.New("invalid public contract reference")
	}
	if err := verifyRef(root, c.File); err != nil {
		return err
	}
	f, e := root.Open(c.File)
	if e != nil {
		return e
	}
	defer f.Close()
	const maxSource = 128 << 10
	b, e := io.ReadAll(io.LimitReader(f, maxSource+1))
	if e != nil || len(b) > maxSource {
		return errors.New("unreadable or oversized contract source")
	}
	// Go parsing only. No imports are resolved and no commands are executed.
	file, e := parser.ParseFile(token.NewFileSet(), c.File, b, parser.SkipObjectResolution)
	if e != nil {
		return fmt.Errorf("cannot parse public contract: %s", c.File)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.Name == c.Symbol {
				return nil
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if s, ok := spec.(*ast.TypeSpec); ok && s.Name.Name == c.Symbol {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("public contract not found: %s#%s", c.File, c.Symbol)
}

func (r registry) audit(root *os.Root) error {
	if r.Schema != "ybf.capabilities/v1" {
		return errors.New("unsupported catalog schema")
	}
	cs, ps := []string{}, []string{}
	check := func(refs []string, cfg []setting) error {
		if len(refs) == 0 {
			return errors.New("missing canonical references")
		}
		for _, p := range refs {
			if err := verifyRef(root, p); err != nil {
				return err
			}
		}
		seen := map[string]bool{}
		for _, s := range cfg {
			if !key.MatchString(s.Key) || seen[s.Key] || !slices.Contains([]string{"host-port", "postgres-url", "https-origin", "present"}, s.Kind) {
				return errors.New("invalid configuration contract")
			}
			seen[s.Key] = true
		}
		return nil
	}
	for _, c := range r.Capabilities {
		cs = append(cs, c.ID)
		if !unique(c.Requires) || !strings.HasPrefix(c.Module, repo) || c.Security == "" || c.Lifecycle == "" {
			return errors.New("incomplete capability contract")
		}
		if err := check(c.References, c.Configuration); err != nil {
			return err
		}
		module := strings.TrimPrefix(c.Module, repo)
		if err := verifyContract(root, module, c.Contract); err != nil {
			return err
		}
		mod := module + "/go.mod"
		if err := verifyRef(root, mod); err != nil {
			return err
		}
		f, err := root.Open(mod)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, 8192))
		f.Close()
		if err != nil {
			return err
		}
		lines := strings.Split(string(b), "\n")
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "module "+c.Module }) {
			return fmt.Errorf("module mismatch: %s", mod)
		}
	}
	for _, p := range r.Profiles {
		ps = append(ps, p.ID)
		if len(p.Requires) == 0 || !unique(append(slices.Clone(p.Requires), p.Optional...)) {
			return errors.New("invalid profile capability list")
		}
		if err := check(p.References, p.Configuration); err != nil {
			return err
		}
		_, err := r.resolve(application{"ybf.application/v1", p.ID, p.Optional})
		if err != nil {
			return err
		}
	}
	for _, entry := range r.BackendContracts {
		if err := check(entry.References, nil); err != nil {
			return err
		}
	}
	if len(cs) == 0 || len(ps) == 0 || !unique(cs) || !unique(ps) {
		return errors.New("invalid capability or profile identities")
	}
	for _, c := range r.Capabilities {
		// Check independent entries even if no shipping profile currently enables one.
		rr := r
		rr.Profiles = []profile{{ID: "audit", Requires: []string{c.ID}}}
		if _, err := rr.resolve(application{Schema: "ybf.application/v1", Profile: "audit"}); err != nil {
			return err
		}
	}
	return nil
}

func validSetting(s setting, v string) bool {
	if v == "" || strings.TrimSpace(v) != v || len(v) > 8192 {
		return false
	}
	switch s.Kind {
	case "present":
		return true
	case "host-port":
		host, port, err := net.SplitHostPort(v)
		n, e := strconv.ParseUint(port, 10, 16)
		return err == nil && e == nil && n > 0 && host != ""
	case "postgres-url", "https-origin":
		u, err := url.Parse(v)
		if err != nil || u.Hostname() == "" || u.Fragment != "" || u.Opaque != "" {
			return false
		}
		if s.Kind == "postgres-url" {
			return (u.Scheme == "postgres" || u.Scheme == "postgresql") && len(u.Path) > 1
		}
		return u.Scheme == "https" && u.User == nil && u.RawQuery == "" && !u.ForceQuery && (u.Path == "" || u.Path == "/")
	default:
		return false
	}
}
func (p plan) validate(lookup func(string) (string, bool)) error {
	for _, s := range p.RequiredConfiguration {
		v, ok := lookup(s.Key)
		if !ok || !validSetting(s, v) {
			return fmt.Errorf("missing or invalid configuration: %s", s.Key)
		}
	}
	return nil
}

func run(args []string, in io.Reader, out io.Writer, lookup func(string) (string, bool)) error {
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "worker" {
		return runWorker(r, args[1:], in, out)
	}
	if len(args) > 0 && args[0] == "backend" {
		return runBackend(r, args[1:], in, out)
	}
	emit := func(v any) error { d := json.NewEncoder(out); d.SetIndent("", "  "); return d.Encode(v) }
	if len(args) == 1 && args[0] == "list" {
		return emit(r)
	}
	if len(args) == 2 {
		switch args[0] {
		case "capability":
			c, ok := r.lookup(args[1])
			if !ok {
				return errors.New("unknown capability")
			}
			return emit(c)
		case "profile":
			p, e := r.resolve(application{Schema: "ybf.application/v1", Profile: args[1]})
			if e != nil {
				return e
			}
			return emit(p)
		case "audit":
			root, e := os.OpenRoot(args[1])
			if e != nil {
				return errors.New("cannot open repository root")
			}
			defer root.Close()
			if e = r.audit(root); e != nil {
				return e
			}
			_, e = fmt.Fprintln(out, "catalog and references verified")
			return e
		}
	}
	if len(args) == 1 && (args[0] == "context" || args[0] == "validate") {
		var a application
		if err := decode(in, &a); err != nil {
			return err
		}
		p, e := r.resolve(a)
		if e != nil {
			return e
		}
		if args[0] == "validate" {
			if e = p.validate(lookup); e != nil {
				return e
			}
		}
		return emit(p)
	}
	return errors.New("usage: ybfctl worker {validate|plan|generate ROOT PRIVATE_PROXY | generate-public ROOT LOCAL_CANDIDATE_PROXY | generate-release ROOT VERIFIED_PUBLIC_KIT} | backend {validate|plan|generate ROOT PRIVATE_PROXY | generate-public ROOT LOCAL_CANDIDATE_PROXY | generate-release ROOT VERIFIED_PUBLIC_KIT} | list | capability ID | profile ID | audit REPO | context < app.json | validate < app.json")
}
func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.LookupEnv); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
