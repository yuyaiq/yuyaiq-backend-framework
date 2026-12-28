package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

const toolBundleMagic = "YBFTOOL1 "
const maxToolBinary = 256 << 20
const bootstrapBudget = 40 * time.Minute
const toolBuildBudget = 20 * time.Minute

type generatorToolSpec struct{ name, pkg, module, version string }

var generatorToolSpecs = []generatorToolSpec{
	{"ogen", "github.com/ogen-go/ogen/cmd/ogen", "github.com/ogen-go/ogen", "v1.26.0"},
	{"sqlc", "github.com/sqlc-dev/sqlc/cmd/sqlc", "github.com/sqlc-dev/sqlc", "v1.31.1"},
}

func toolCacheKey(t generatorToolSpec, mod, sum []byte) string {
	return t.name + "-" + backendDigest([]byte("ybf-toolchain-v1\n"+runtime.GOOS+"\n"+runtime.GOARCH+"\n"+"go1.27.5\nCGO_ENABLED=0\n-trimpath\n"+t.pkg+"@"+t.version+"\n"+backendDigest(mod)+"\n"+backendDigest(sum))) + ".bundle"
}

func verifyToolIdentity(info *debug.BuildInfo, t generatorToolSpec, sum []byte) bool {
	if info == nil || info.Path != t.pkg || info.Main.Path != t.module || info.Main.Version != t.version || info.Main.Replace != nil || !publicGeneratorSecurityIdentity(info, t.name) {
		return false
	}
	locked := make(map[string]string)
	for _, line := range strings.Split(string(sum), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			locked[f[0]+" "+f[1]] = f[2]
		}
	}
	verify := func(m *debug.Module) bool {
		return m != nil && m.Replace == nil && m.Sum != "" && locked[m.Path+" "+m.Version] == m.Sum
	}
	if !verify(&info.Main) {
		return false
	}
	for _, m := range info.Deps {
		if !verify(m) {
			return false
		}
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	return settings["CGO_ENABLED"] == "0" && settings["GOOS"] == runtime.GOOS && settings["GOARCH"] == runtime.GOARCH && settings["-trimpath"] == "true"
}

func verifyToolBytes(b []byte, t generatorToolSpec, sum []byte) error {
	if len(b) == 0 || len(b) > maxToolBinary {
		return errors.New("invalid generator tool size")
	}
	info, e := buildinfo.Read(bytes.NewReader(b))
	if e != nil || !verifyToolIdentity(info, t, sum) {
		return errors.New("generator tool does not have the approved locked identity")
	}
	return nil
}

func toolBundle(b []byte) []byte {
	return append([]byte(toolBundleMagic+backendDigest(b)+"\n"), b...)
}
func readToolBundle(r *secureOutputRoot, name string, t generatorToolSpec, sum []byte) ([]byte, error) {
	if e := r.check(); e != nil {
		return nil, e
	}
	f, e := openOutputMarker(r.dir, name, false)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxToolBinary+128))
	if e != nil {
		return nil, e
	}
	header, payload, ok := bytes.Cut(b, []byte{'\n'})
	if !ok || string(header) != toolBundleMagic+backendDigest(payload) {
		return nil, errors.New("generator cache checksum mismatch")
	}
	if e = verifyToolBytes(payload, t, sum); e != nil {
		return nil, e
	}
	if e = r.check(); e != nil {
		return nil, e
	}
	return payload, nil
}

// A new cache is published as a single native, exclusive atomic rename.
// Concurrent builders may do redundant work; no stale lock or partial bundle
// is ever considered ready. A losing builder independently checks the winner.
func publishToolBundle(ctx context.Context, r *secureOutputRoot, name string, b []byte) (err error) {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := r.check(); e != nil {
		return e
	}
	var token [16]byte
	if _, e := rand.Read(token[:]); e != nil {
		return e
	}
	provisional := ".tool-" + hex.EncodeToString(token[:])
	f, e := openOutputMarker(r.dir, provisional, true)
	if e != nil {
		return e
	}
	entry := &outputFile{f: f, parent: r.dir, name: provisional, expected: b, marker: true}
	committed := false
	defer func() {
		if !committed {
			if e := removeOutputMarker(entry); e != nil {
				err = errOwnedCleanup
			}
		}
		_ = f.Close()
	}()
	if n, e := f.Write(b); e != nil || n != len(b) {
		return errors.New("generator cache write failed")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = entry.check(); e != nil {
		return e
	}
	if e = r.check(); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = commitOutputMarkerAs(entry, name); e != nil {
		return e
	}
	committed = true
	return nil
}

func openToolCache() (*secureOutputRoot, error) {
	base := os.Getenv("YBF_TOOL_CACHE_ROOT")
	if base == "" {
		var e error
		base, e = os.UserHomeDir()
		if e != nil {
			return nil, errors.New("private tool-cache home required")
		}
	}
	if !filepath.IsAbs(base) {
		return nil, errors.New("tool-cache root must be absolute")
	}
	home, e := openSecureOutputRoot(base)
	if e != nil {
		return nil, errors.New("private supported tool-cache root required")
	}
	defer home.Close()
	d, e := openOutputChild(home.dir, ".ybf-toolchain-v1", true)
	if errors.Is(e, fs.ErrExist) {
		d, e = openOutputChild(home.dir, ".ybf-toolchain-v1", false)
	}
	if e != nil {
		return nil, errors.New("unsafe generator cache directory")
	}
	defer d.close()
	if e = home.check(); e != nil {
		return nil, e
	}
	return openSecureOutputRoot(filepath.Join(home.path, ".ybf-toolchain-v1"))
}

func preparePublicTools(parent context.Context, proxy, goExe string, env []string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(parent, bootstrapBudget)
	defer cancel()
	if e := ctx.Err(); e != nil {
		return nil, generationStepError("tool-bootstrap", e)
	}
	cache, e := openToolCache()
	if e != nil {
		return nil, e
	}
	defer cache.Close()
	// Never trust a preexisting mutable Go cache for executable preparation.
	// A new private build stage has its own Go module/build caches; only
	// authenticated bundles survive to later invocations.
	started := time.Now()
	paths := map[string]string{}
	for _, t := range generatorToolSpecs {
		if e = ctx.Err(); e != nil {
			return nil, generationStepError("tool-bootstrap-"+t.name, e)
		}
		mod, e := publicGeneratorTools.ReadFile("public-tools/" + t.name + ".mod")
		if e != nil {
			return nil, e
		}
		sum, e := publicGeneratorTools.ReadFile("public-tools/" + t.name + ".sum")
		if e != nil {
			return nil, e
		}
		key := toolCacheKey(t, mod, sum)
		binary, e := readToolBundle(cache, key, t, sum)
		if errors.Is(e, fs.ErrNotExist) {
			fmt.Fprintln(os.Stderr, "ybfctl: preparing pinned "+t.name)
			phase, stop := context.WithTimeout(ctx, toolBuildBudget)
			t0 := time.Now()
			binary, e = buildPublicTool(phase, cache, t, mod, sum, proxy, goExe, env)
			stop()
			if e != nil {
				return nil, e
			}
			if e = publishToolBundle(ctx, cache, key, toolBundle(binary)); e != nil {
				if !errors.Is(e, fs.ErrExist) {
					return nil, generationStepError("tool-cache-"+t.name, e)
				}
			}
			fmt.Fprintf(os.Stderr, "ybfctl: prepared pinned %s in %s\n", t.name, time.Since(t0).Round(time.Millisecond))
			// Read the authoritative persisted bundle even when this builder won.
			binary, e = readToolBundle(cache, key, t, sum)
		} else if e == nil {
			fmt.Fprintln(os.Stderr, "ybfctl: reusing verified "+t.name)
		}
		if e != nil {
			return nil, errors.New("generator cache invalid; use a new private tool-cache root")
		}
		// Never execute from a persistent cache path. Copy authenticated bytes
		// into the caller's unique securely leased generation stage.
		name := "verified-" + t.name
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		path := filepath.Join(filepath.Dir(proxy), name)
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
		if e != nil {
			return nil, errors.New("cannot create isolated generator tool")
		}
		n, e := f.Write(binary)
		closeErr := f.Close()
		if e != nil || closeErr != nil || n != len(binary) {
			return nil, errors.New("cannot prepare isolated generator tool")
		}
		readback, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(readback, binary) {
			return nil, errors.New("isolated generator tool checksum mismatch")
		}
		paths[t.pkg+"@"+t.version] = path
	}
	fmt.Fprintf(os.Stderr, "ybfctl: tool bootstrap complete in %s\n", time.Since(started).Round(time.Millisecond))
	return paths, nil
}

func buildPublicTool(ctx context.Context, cache *secureOutputRoot, t generatorToolSpec, mod, sum []byte, proxy, goExe string, env []string) (binary []byte, err error) {
	stage, e := cache.stage()
	if e != nil {
		return nil, e
	}
	defer func() {
		if e := stage.cleanup(); e != nil && err == nil {
			err = e
		}
	}()
	if e = stage.check(); e != nil {
		return nil, e
	}
	for _, name := range []string{"mod", "build", "gopath"} {
		d, e := openOutputChild(stage.dir, name, true)
		if e != nil {
			return nil, errUnsafeChild
		}
		d.close()
	}
	clean := make([]string, 0, len(env)+5)
	for _, v := range env {
		k, _, _ := strings.Cut(v, "=")
		switch strings.ToUpper(k) {
		case "GOPATH", "GOMODCACHE", "GOCACHE", "CGO_ENABLED":
			continue
		}
		clean = append(clean, v)
	}
	clean = append(clean, "GOPATH="+filepath.Join(stage.path, "gopath"), "GOMODCACHE="+filepath.Join(stage.path, "mod"), "GOCACHE="+filepath.Join(stage.path, "build"), "CGO_ENABLED=0")
	// The Go tool owns read-only cache directories. Clean only this exact,
	// verified stage in an independently bounded cleanup before removing it.
	defer func() {
		if e := stage.check(); e != nil {
			err = errOwnedCleanup
			return
		}
		cctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		cmd := exec.Command(goExe, "clean", "-modcache")
		cmd.Dir = stage.path
		cmd.Env = append(append([]string(nil), clean...), "GOPROXY=off")
		if _, _, e := ownedCommandOutput(cctx, cmd); e != nil {
			err = errOwnedCleanup
		}
	}()
	if e = writeBackendFile(stage.path, "go.mod", mod); e != nil {
		return nil, e
	}
	if e = writeBackendFile(stage.path, "go.sum", sum); e != nil {
		return nil, e
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(proxy)}
	proxyURL := u.String()
	if os.Getenv("UAG_OFFLINE") != "1" {
		var stop func()
		proxyURL, stop, e = startGuardedModuleProxy(proxy)
		if e != nil {
			return nil, e
		}
		defer stop()
	}
	name := "tool"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	p := filepath.Join(stage.path, name)
	cmd := exec.Command(goExe, "build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-o", p, t.pkg)
	cmd.Dir = stage.path
	cmd.Env = append(append([]string(nil), clean...), "GOPROXY="+proxyURL)
	_, _, e = ownedCommandOutput(ctx, cmd)
	if errors.Is(e, errOwnedCleanup) {
		return nil, generationStepError("tool-bootstrap-"+t.name, e)
	}
	if cause := ctx.Err(); cause != nil {
		return nil, generationStepError("tool-bootstrap-"+t.name, cause)
	}
	if e != nil {
		return nil, generationStepError("tool-bootstrap-"+t.name, e)
	}
	if e = stage.check(); e != nil {
		return nil, e
	}
	// Go may create an executable with 0755 on Linux; restrict only this owned
	// stage file, then verify the native no-follow identity before reading it.
	if e = os.Chmod(p, 0700); e != nil {
		return nil, e
	}
	f, e := openOutputFile(stage.dir, name, false)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxToolBinary+1))
	if e != nil {
		return nil, e
	}
	if e = verifyToolBytes(b, t, sum); e != nil {
		return nil, e
	}
	actualMod, e := os.ReadFile(filepath.Join(stage.path, "go.mod"))
	if e != nil || !bytes.Equal(actualMod, mod) {
		return nil, errors.New("generator module lock changed")
	}
	actualSum, e := os.ReadFile(filepath.Join(stage.path, "go.sum"))
	if e != nil || !bytes.Equal(actualSum, sum) {
		return nil, errors.New("generator checksum lock changed")
	}
	return b, nil
}
