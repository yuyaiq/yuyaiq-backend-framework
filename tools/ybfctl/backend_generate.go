package main

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"
)

type backendFile struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Bytes     int    `json:"bytes"`
	Ownership string `json:"ownership"`
}
type backendManifest struct {
	Schema string        `json:"schema"`
	Plan   backendPlan   `json:"plan"`
	Files  []backendFile `json:"files"`
}
type backendTool func(ctx context.Context, directory string, args ...string) error

const otelModule = repo + "adapters/otel"

type backendModule struct {
	PublicRelease    bool   `json:"public_release,omitempty"`
	PublicSimulation bool   `json:"public_simulation,omitempty"`
	Path             string `json:"path"`
	Version          string `json:"version"`
	SourceSHA        string `json:"source_sha"`  // SHA-256 of the module ZIP, not a Git commit.
	InfoSHA          string `json:"info_sha256"` // SHA-256 of the sealed (normalized) .info served to Go.
	TagRef           string `json:"tag_ref"`     // Official annotated tag; empty for a local-only kit.
	Commit           string `json:"tag_commit"`  // Commit the tag peels to; never a later distribution commit.
	InfoTime         string `json:"info_time"`
	ModSHA           string `json:"mod_sha256"`
	ZipSHA           string `json:"zip_sha256"`
	Sum              string `json:"go_sum"`
	ModSum           string `json:"go_mod_sum"`
}

func copyBackendProxy(from, to string, modules []backendModule) error {
	r, err := os.OpenRoot(from)
	if err != nil {
		return errors.New("verified private module proxy directory required")
	}
	defer r.Close()
	for _, m := range modules {
		for _, a := range []struct{ ext, sum string }{{".info", m.InfoSHA}, {".mod", m.ModSHA}, {".zip", m.ZipSHA}} {
			path := m.Path + "/@v/" + m.Version + a.ext
			if e := verifyRef(r, path); e != nil {
				return errors.New("invalid private module proxy artifact")
			}
			f, e := r.Open(path)
			if e != nil {
				return errors.New("missing private module proxy artifact")
			}
			b, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
			f.Close()
			if e == nil && a.ext == ".info" && len(b) <= 2<<20 {
				b, e = sealedModuleInfo(m, b)
			}
			if e != nil || len(b) > 2<<20 || backendDigest(b) != a.sum {
				return errors.New("private module proxy artifact does not match the approved source")
			}
			if e = writeBackendFile(to, path, b); e != nil {
				return e
			}
		}
	}
	return nil
}
func writeBackendFile(dir, path string, b []byte) error {
	if !validRef(path) {
		return errors.New("invalid generated path")
	}
	dst := filepath.Join(dir, filepath.FromSlash(path))
	if e := os.MkdirAll(filepath.Dir(dst), 0700); e != nil {
		return e
	}
	return os.WriteFile(dst, b, 0600)
}

func pinnedBackendTool(proxy string) (backendTool, error) {
	return pinnedBackendToolWithModules(proxy, []backendModule{coreArtifact, postgresArtifact})
}

func pinnedBackendToolWithModules(proxy string, modules []backendModule) (backendTool, error) {
	return pinnedGenerationTool(proxy, modules, true)
}

//go:embed public-tools/*.mod public-tools/*.sum
var publicGeneratorTools embed.FS

// publicGeneratorSecurityIdentity verifies the exact security-sensitive build
// dependencies without changing the historical private execution mode.
func publicGeneratorSecurityIdentity(info *debug.BuildInfo, name string) bool {
	has := func(path, version string) bool {
		return slices.ContainsFunc(info.Deps, func(d *debug.Module) bool {
			return d != nil && d.Path == path && d.Version == version && d.Replace == nil
		})
	}
	if info.GoVersion != "go1.27.5" || !has("golang.org/x/net", "v0.64.0") {
		return false
	}
	if name == "sqlc" {
		return has("google.golang.org/grpc", "v1.83.2") &&
			has("github.com/google/cel-go", "v0.30.0")
	}
	return name == "ogen"
}

func pinnedGenerationTool(proxy string, modules []backendModule, backendTools bool) (backendTool, error) {
	goExe, e := exec.LookPath("go")
	if e != nil {
		return nil, errors.New("Go 1.27.5 is required")
	}
	goExe, e = filepath.Abs(goExe)
	if e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(proxy)}
	env := []string{}
	for _, k := range []string{"PATH", "HOME", "USERPROFILE", "SystemRoot", "TMPDIR", "TEMP", "TMP", "GOPATH", "GOMODCACHE", "GOCACHE", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	env = append(env, "GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOPRIVATE="+privateModulePatterns,
		"GONOPROXY=none", "GONOSUMDB="+privateModulePatterns, "GOSUMDB=sum.golang.org", "GOVCS=*:off", "GOFLAGS=")
	v := exec.Command(goExe, "version")
	v.Env = env
	result, e := v.Output()
	if e != nil || !strings.HasPrefix(string(result), "go version go1.27.5 ") {
		return nil, errors.New("exact Go version 1.27.5 required")
	}
	public := slices.ContainsFunc(modules, func(m backendModule) bool { return m.PublicSimulation || m.PublicRelease })
	var pinned map[string]string
	toolLocks := map[string]string{}
	if backendTools && public {
		// Each tool retains its existing exact main module version, but runs
		// with an independently resolved build-tool security lock. The application
		// go.mod/go.sum and historical private generator behavior do not change.
		for _, t := range []struct{ name, ref string }{{"ogen", ogenTool}, {"sqlc", sqlcTool}} {
			for _, ext := range []string{".mod", ".sum"} {
				raw, err := publicGeneratorTools.ReadFile("public-tools/" + t.name + ext)
				if err != nil {
					return nil, err
				}
				if err = writeBackendFile(filepath.Dir(proxy), "public-tool-"+t.name+ext, raw); err != nil {
					return nil, err
				}
			}
			toolLocks[t.ref] = filepath.Join(filepath.Dir(proxy), "public-tool-"+t.name+".mod")
		}
	}
	if d := os.Getenv("UAG_TOOLS_DIR"); backendTools && d != "" {
		if !filepath.IsAbs(d) {
			return nil, errors.New("UAG_TOOLS_DIR must be absolute")
		}
		pinned = map[string]string{}
		for _, t := range []struct{ name, pkg, mod, version string }{
			{"ogen", "github.com/ogen-go/ogen/cmd/ogen", "github.com/ogen-go/ogen", "v1.26.0"},
			{"sqlc", "github.com/sqlc-dev/sqlc/cmd/sqlc", "github.com/sqlc-dev/sqlc", "v1.31.1"},
		} {
			path := filepath.Join(d, t.name)
			info, e := buildinfo.ReadFile(path)
			if e != nil || info.Path != t.pkg || info.Main.Path != t.mod || info.Main.Version != t.version || info.Main.Replace != nil {
				return nil, errors.New("preinstalled generator tool does not have the pinned identity")
			}
			if public && !publicGeneratorSecurityIdentity(info, t.name) {
				return nil, errors.New("preinstalled public generator tool lacks approved security identity")
			}
			pinned[t.pkg+"@"+t.version] = path
		}
	}
	return func(ctx context.Context, dir string, args ...string) error {
		exe := goExe
		cli := args
		if len(args) >= 2 && args[0] == "run" && pinned[args[1]] != "" {
			exe = pinned[args[1]]
			cli = args[2:]
		} else if len(args) >= 2 && args[0] == "run" && toolLocks[args[1]] != "" {
			pkg, _, ok := strings.Cut(args[1], "@")
			if !ok {
				return errors.New("missing pinned tool version")
			}
			cli = append([]string{"run", "-buildvcs=false", "-mod=readonly", "-modfile=" + toolLocks[args[1]], pkg}, args[2:]...)
		}
		proxyURL := u.String()
		if exe == goExe && os.Getenv("UAG_OFFLINE") != "1" {
			var stop func()
			var err error
			proxyURL, stop, err = startGuardedModuleProxy(proxy)
			if err != nil {
				return err
			}
			defer stop()
		}
		cmd := exec.CommandContext(ctx, exe, cli...)
		cmd.Dir = dir
		cmd.Env = append(append([]string(nil), env...), "GOPROXY="+proxyURL)
		if _, e := cmd.Output(); e != nil {
			if failure, ok := e.(*exec.ExitError); ok && (strings.Contains(string(failure.Stderr), "yuyaiq-backend-framework") || strings.Contains(string(failure.Stderr), strings.TrimSuffix(repo, "/"))) {
				return fmt.Errorf("pinned tool step failed: %s: private module missing or invalid in the verified local kit: %w", args[0], e)
			}
			return fmt.Errorf("pinned tool step failed: %s: %w", args[0], e)
		}
		return nil
	}, nil
}

// backendDestination accepts only a direct child and does not follow symlinks.
// A caller must own the output root; an unrelated concurrent writer is not
// required to cooperate. Publishing never overwrites an existing file.
func backendDestination(root *os.Root, name string, create bool) (*os.Root, error) {
	if !backendName.MatchString(name) {
		return nil, errors.New("invalid application directory name")
	}
	directory, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	entries, e := directory.Readdirnames(4097)
	directory.Close()
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(entries) > 4096 {
		return nil, errors.New("output root entry limit exceeded")
	}
	for _, s := range entries {
		if s != name && strings.EqualFold(s, name) {
			return nil, errors.New("case-insensitive output collision")
		}
	}
	if create {
		if e := root.Mkdir(name, 0700); e != nil && !errors.Is(e, fs.ErrExist) {
			return nil, e
		}
	}
	fi, e := root.Lstat(name)
	if errors.Is(e, fs.ErrNotExist) && !create {
		return nil, nil
	}
	if e != nil || !fi.IsDir() {
		return nil, errors.New("output must be a real empty directory")
	}
	out, e := root.OpenRoot(name)
	if e != nil {
		return nil, e
	}
	x, e := out.Stat(".")
	if e != nil || !os.SameFile(fi, x) {
		out.Close()
		return nil, errors.New("destination changed during generation")
	}
	f, e := out.Open(".")
	if e != nil {
		out.Close()
		return nil, e
	}
	_, e = f.Readdirnames(1)
	f.Close()
	if e != io.EOF {
		out.Close()
		return nil, errors.New("destination is not empty")
	}
	return out, nil
}

func generateBackend(p backendPlan, rootName, proxyName string) (backendManifest, error) {
	return generateBackendWith(p, rootName, proxyName, func(proxy string) (backendTool, error) {
		return pinnedBackendToolWithModules(proxy, p.PrivateModules)
	})
}
func generateBackendWith(p backendPlan, rootName, proxyName string, mkTool func(string) (backendTool, error)) (result backendManifest, err error) {
	// External build tools execute only in a disposable private work directory;
	// installation into the authorized root uses anchored, exclusive writes.
	fi, e := os.Lstat(rootName)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return result, errors.New("use a private, non-symlink output root")
	}
	root, e := os.OpenRoot(rootName)
	if e != nil {
		return result, errors.New("root must be an existing authorized directory")
	}
	defer root.Close()
	if stable, e := root.Stat("."); e != nil || !os.SameFile(fi, stable) {
		return result, errors.New("output root replaced")
	}
	previous, e := backendDestination(root, p.Destination, false)
	if e != nil {
		return result, e
	}
	if previous != nil {
		defer previous.Close()
	}
	stage, e := os.MkdirTemp("", "uag-001a-")
	if e != nil {
		return result, e
	}
	defer os.RemoveAll(stage)
	proxy := filepath.Join(stage, "proxy")
	if e = copyBackendProxy(proxyName, proxy, p.PrivateModules); e != nil {
		return result, e
	}
	tool, e := mkTool(proxy)
	if e != nil {
		return result, e
	}
	src := filepath.Join(stage, "app")
	sources, e := renderBackend(p)
	if e != nil {
		return result, e
	}
	for path, b := range sources {
		if strings.HasSuffix(path, ".go") {
			b, e = format.Source(b)
			if e != nil {
				return result, fmt.Errorf("invalid rendered Go: %s: %w", path, e)
			}
		}
		if e = writeBackendFile(src, path, b); e != nil {
			return result, e
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	for _, args := range [][]string{
		{"run", ogenTool, "-config", "ogen.yaml", "-target", "internal/api", "-package", "api", "-initialisms", "ID", "openapi.json"},
		{"run", sqlcTool, "generate", "-f", "sqlc.yaml"},
		{"mod", "tidy"},
		{"mod", "verify"},
		{"test", "-buildvcs=false", "-mod=readonly", "-run", "^$", "./..."},
	} {
		if e = tool(ctx, src, args...); e != nil {
			return result, fmt.Errorf("generation %v: %w", args[:2], e)
		}
	}
	mod, e := os.ReadFile(filepath.Join(src, "go.mod"))
	if e != nil || !bytes.Equal(mod, sources["go.mod"]) {
		return result, errors.New("resolved module graph differs from the approved runtime lock")
	}
	sum, e := os.ReadFile(filepath.Join(src, "go.sum"))
	if e != nil || !bytes.Equal(sum, sources["go.sum"]) {
		return result, errors.New("resolved module checksums differ from the runtime lock")
	}
	if e = pinsPrivateSums(sum, p.PrivateModules); e != nil {
		return result, e
	}

	contents := map[string][]byte{}
	e = filepath.WalkDir(src, func(path string, de fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if de.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(src, path)
		rel = filepath.ToSlash(rel)
		if e != nil || !validRef(rel) || !de.Type().IsRegular() {
			return errors.New("tool produced unsafe output")
		}
		if !slices.Contains(p.Files, rel) &&
			!((filepath.ToSlash(filepath.Dir(rel)) == "internal/db" || filepath.ToSlash(filepath.Dir(rel)) == "internal/api") && strings.HasSuffix(rel, ".go")) {
			return errors.New("tool produced an unexpected output")
		}
		if len(contents) >= 100 {
			return errors.New("generated file count limit exceeded")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if len(b) > 4<<20 {
			return errors.New("generated file size limit exceeded")
		}
		contents[rel] = b
		return nil
	})
	if e != nil {
		return result, e
	}
	for _, name := range p.Files {
		if name != "generation.json" && contents[name] == nil {
			return result, errors.New("required generated file missing")
		}
	}
	for _, dir := range []string{"internal/api/", "internal/db/"} {
		found := false
		for f := range contents {
			found = found || strings.HasPrefix(f, dir)
		}
		if !found {
			return result, errors.New("pinned tool output missing")
		}
	}
	result = backendManifest{Schema: "ybf.generator.manifest/v1", Plan: p}
	for _, path := range orderedFiles(contents) {
		b := contents[path]
		owner := "generator"
		if path == "business.go" || path == "cmd/server/authority.go" {
			owner = "application-extension"
		}
		if strings.HasPrefix(path, "internal/api/") {
			owner = "ogen"
		}
		if strings.HasPrefix(path, "internal/db/") {
			owner = "sqlc"
		}
		result.Files = append(result.Files, backendFile{Path: path, Bytes: len(b), SHA256: backendDigest(b), Ownership: owner})
	}
	encoded, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		return result, e
	}
	contents["generation.json"] = append(encoded, '\n')
	out, e := backendDestination(root, p.Destination, true)
	if e != nil {
		return result, e
	}
	defer out.Close()
	if previous != nil {
		a, ae := previous.Stat(".")
		b, be := out.Stat(".")
		if ae != nil || be != nil || !os.SameFile(a, b) {
			return result, errors.New("destination was replaced")
		}
	}
	if e = publishBackend(out, contents); e != nil {
		return result, fmt.Errorf("publish interrupted; partial destination preserved: %w", e)
	}
	return result, nil
}
func pinsPrivateSums(sum []byte, modules []backendModule) error {
	lines := strings.Split(string(sum), "\n")
	for _, m := range modules {
		key := m.Path + " " + m.Version
		if !slices.Contains(lines, key+" "+m.Sum) || !slices.Contains(lines, key+"/go.mod "+m.ModSum) {
			return errors.New("generated module does not pin the verified private module checksums")
		}
	}
	return nil
}
func orderedFiles(b map[string][]byte) []string {
	names := make([]string, 0, len(b))
	for n := range b {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
func publishBackend(out *os.Root, contents map[string][]byte) error {
	names := orderedFiles(contents)
	// Write the manifest last so interrupted publication is not a complete artifact.
	names = slices.DeleteFunc(names, func(n string) bool { return n == "generation.json" })
	names = append(names, "generation.json")
	return publishGeneratedFiles(out, contents, names)
}

// publishGeneratedFiles anchors exclusive creation and checks the installed bytes.
func publishGeneratedFiles(out *os.Root, contents map[string][]byte, names []string) error {
	for _, p := range names {
		if !validRef(p) {
			return errors.New("invalid output path")
		}
		parent := filepath.ToSlash(filepath.Dir(p))
		if parent != "." {
			parts := strings.Split(parent, "/")
			for k := range parts {
				d := strings.Join(parts[:k+1], "/")
				if err := out.Mkdir(d, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
					return err
				}
				fi, err := out.Lstat(d)
				if err != nil || !fi.IsDir() {
					return errors.New("unsafe output directory")
				}
			}
		}
		f, e := out.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(contents[p])
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
	}
	for _, path := range names {
		f, e := out.Open(path)
		if e != nil {
			return e
		}
		expected := contents[path]
		b, e := io.ReadAll(io.LimitReader(f, int64(len(expected))+1))
		f.Close()
		if e != nil || backendDigest(b) != backendDigest(expected) {
			return errors.New("installed output failed byte verification")
		}
	}
	return nil
}
