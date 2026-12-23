package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

var (
	errUnsafeRoot           = errors.New("use a private, non-symlink output root")
	errRootChanged          = errors.New("output root replaced")
	errDestinationExists    = errors.New("destination already exists")
	errDestinationChanged   = errors.New("destination was replaced")
	errUnsafeChild          = errors.New("unsafe output directory")
	errMarkerOutcomeUnknown = errors.New("completion marker outcome unknown; preserve output for reconciliation")
	errUnsupportedRoot      = errors.New("secure output root unsupported on this platform or filesystem")
)

// Each platform supplies directory-relative, no-follow opens and verifies the
// native identity, owner, effective permission policy and filesystem.
type outputIdentity struct {
	volume, mount uint64
	file          [16]byte
}
type outputDir struct {
	file   *os.File
	id     outputIdentity
	parent *outputDir
	name   string
}

func (d *outputDir) close() {
	if d != nil && d.file != nil {
		_ = d.file.Close()
	}
}

type secureOutputRoot struct {
	path   string
	chain  []*outputDir
	dir    *outputDir
	anchor *os.Root
}

func closeDirs(ds []*outputDir) {
	for i := len(ds) - 1; i >= 0; i-- {
		ds[i].close()
	}
}

func openSecureOutputRoot(name string) (*secureOutputRoot, error) {
	path, err := outputPath(name)
	if err != nil {
		return nil, errUnsafeRoot
	}
	chain, err := openOutputChain(path)
	if err != nil {
		return nil, err
	}
	last := chain[len(chain)-1]
	anchor, err := os.OpenRoot(path)
	if err != nil {
		closeDirs(chain)
		return nil, errUnsafeRoot
	}
	a, ae := anchor.Stat(".")
	b, be := last.file.Stat()
	if ae != nil || be != nil || !os.SameFile(a, b) {
		anchor.Close()
		closeDirs(chain)
		return nil, errRootChanged
	}
	return &secureOutputRoot{path: path, chain: chain, dir: last, anchor: anchor}, nil
}
func (r *secureOutputRoot) Close() {
	if r.anchor != nil {
		_ = r.anchor.Close()
		r.anchor = nil
	}
	closeDirs(r.chain)
	r.chain = nil
}
func (r *secureOutputRoot) check() error {
	fresh, err := openOutputChain(r.path)
	if err != nil {
		return errRootChanged
	}
	defer closeDirs(fresh)
	if len(fresh) != len(r.chain) {
		return errRootChanged
	}
	for i := range fresh {
		if fresh[i].id != r.chain[i].id {
			return errRootChanged
		}
	}
	return nil
}
func (d *outputDir) check() error {
	if err := checkOutputDir(d, true, false); err != nil {
		return errUnsafeChild
	}
	if d.parent == nil {
		return nil
	}
	// Re-open from the held parent, not a multi-component pathname.
	fresh, err := openOutputChild(d.parent, d.name, false)
	if err != nil {
		return errDestinationChanged
	}
	defer fresh.close()
	if fresh.id != d.id {
		return errDestinationChanged
	}
	return nil
}
func sameVolume(a, b outputIdentity) bool { return a.volume == b.volume && a.mount == b.mount }
func readEmpty(d *outputDir) error {
	// Obtain a fresh directory enumerator relative to its held parent.
	// NT relative name "." is not a portable directory-open operation.
	// Reopening the actual component also proves the name still refers to
	// the held identity before inspecting the empty destination.
	if d.parent == nil {
		return errUnsafeChild
	}
	f, e := openOutputChild(d.parent, d.name, false)
	if e != nil {
		return errUnsafeChild
	}
	defer f.close()
	if f.id != d.id {
		return errDestinationChanged
	}
	_, e = f.file.Readdirnames(1)
	if e != io.EOF {
		return errors.New("destination is not empty")
	}
	return nil
}
func outputName(name string) bool {
	return backendName.MatchString(name) && safeOutputComponent(name)
}
func (r *secureOutputRoot) checkName(name string) error {
	if !outputName(name) {
		return errors.New("invalid application directory name")
	}
	if err := r.check(); err != nil {
		return err
	}
	f, e := r.anchor.Open(".")
	if e != nil {
		return errUnsafeRoot
	}
	defer f.Close()
	entries, e := f.Readdirnames(4097)
	if e != nil && e != io.EOF {
		return errUnsafeRoot
	}
	if len(entries) > 4096 {
		return errors.New("output root entry limit exceeded")
	}
	for _, s := range entries {
		if s != name && strings.EqualFold(s, name) {
			return errors.New("case-insensitive output collision")
		}
	}
	return nil
}
func (r *secureOutputRoot) inspect(name string, worker bool) (*outputDir, error) {
	if e := r.checkName(name); e != nil {
		return nil, e
	}
	d, e := openOutputChild(r.dir, name, false)
	if errors.Is(e, fs.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errUnsafeChild
	}
	if worker {
		d.close()
		return nil, errDestinationExists
	}
	if e = readEmpty(d); e != nil {
		d.close()
		return nil, e
	}
	return d, nil
}
func (r *secureOutputRoot) reserve(name string, previous *outputDir) (*outputDir, error) {
	if e := r.checkName(name); e != nil {
		return nil, e
	}
	if previous != nil {
		if e := previous.check(); e != nil {
			return nil, e
		}
		if e := readEmpty(previous); e != nil {
			return nil, e
		}
		d, e := openOutputChild(r.dir, name, false)
		if e != nil {
			return nil, errDestinationChanged
		}
		if d.id != previous.id {
			d.close()
			return nil, errDestinationChanged
		}
		return d, nil
	}
	d, e := openOutputChild(r.dir, name, true)
	if errors.Is(e, fs.ErrExist) {
		return nil, errDestinationExists
	}
	if e != nil {
		return nil, errUnsafeChild
	}
	return d, nil
}

// Stage lives as a newly created private, validated child of the held root.
// It is not the generated destination; caller-owned or replaced objects are
// never recursively deleted. External pinned tools run only in this stage.
type outputStage struct {
	root       *secureOutputRoot
	dir        *outputDir
	path, name string
	closed     bool
}

func (r *secureOutputRoot) stage() (*outputStage, error) {
	if e := r.check(); e != nil {
		return nil, e
	}
	for i := 0; i < 8; i++ {
		var token [16]byte
		if _, e := rand.Read(token[:]); e != nil {
			return nil, e
		}
		name := ".ybf-stage-" + hex.EncodeToString(token[:])
		d, e := openOutputChild(r.dir, name, true)
		if errors.Is(e, fs.ErrExist) {
			continue
		}
		if e != nil {
			return nil, errUnsafeChild
		}
		return &outputStage{root: r, dir: d, path: filepath.Join(r.path, name), name: name}, nil
	}
	return nil, errUnsafeChild
}
func (s *outputStage) check() error {
	if e := s.root.check(); e != nil {
		return e
	}
	return s.dir.check()
}
func (s *outputStage) cleanup() error {
	if s.closed {
		return nil
	}
	s.closed = true
	e := s.check()
	s.dir.close()
	if e != nil {
		return e
	}
	// Verify identity once more after releasing the Windows no-delete lease.
	// Only a trusted-principal race could occur after this point.
	d, e := openOutputChild(s.root.dir, s.name, false)
	if e != nil {
		return errDestinationChanged
	}
	same := d.id == s.dir.id
	d.close()
	if !same {
		return errDestinationChanged
	}
	return s.root.anchor.RemoveAll(s.name)
}
func safeGeneratedRef(p string) bool {
	if !validRef(p) {
		return false
	}
	for _, n := range strings.Split(p, "/") {
		if !safeOutputComponent(n) {
			return false
		}
	}
	return true
}

type outputFile struct {
	f        *os.File
	parent   *outputDir
	name     string
	expected []byte
	marker   bool
}

func (f *outputFile) checkIdentity() error {
	return f.checkIdentityAt(f.name)
}
func (f *outputFile) checkIdentityAt(name string) error {
	if e := checkOutputFile(f.f, f.parent); e != nil {
		return e
	}
	open := openOutputFile
	if f.marker {
		open = openOutputMarker
	}
	current, e := open(f.parent, name, false)
	if e != nil {
		return errDestinationChanged
	}
	defer current.Close()
	a, ae := f.f.Stat()
	b, be := current.Stat()
	if ae != nil || be != nil || !os.SameFile(a, b) {
		return errDestinationChanged
	}
	return nil
}
func (f *outputFile) check() error {
	if e := f.checkIdentity(); e != nil {
		return e
	}
	return f.checkBytes()
}
func (f *outputFile) checkBytes() error {
	if _, e := f.f.Seek(0, io.SeekStart); e != nil {
		return e
	}
	bts, e := io.ReadAll(io.LimitReader(f.f, int64(len(f.expected))+1))
	if e != nil || len(bts) != len(f.expected) || backendDigest(bts) != backendDigest(f.expected) {
		return errors.New("installed output failed byte verification")
	}
	return nil
}

const completionName = "generation.json"

// Test-only per-invocation failure seams, nil in production. Every real
// operation remains mandatory unless a deterministic test injects failure.
type markerFaults struct {
	write        func(*os.File, []byte) (int, error)
	sync         func(*os.File) error
	readback     func(*outputFile) error
	beforeCommit func()
	commit       func(*outputFile) error
	cleanup      func(*outputFile) error
}

func publishCompletion(ctx context.Context, r *secureOutputRoot, d *outputDir, data []byte, checkPayload func() error, faults *markerFaults) (err error) {
	var token [16]byte
	if _, e := rand.Read(token[:]); e != nil {
		return e
	}
	name := ".ybf-marker-" + hex.EncodeToString(token[:])
	f, e := openOutputMarker(d, name, true)
	if e != nil {
		return fmt.Errorf("marker create: %w", e)
	}
	m := &outputFile{f: f, parent: d, name: name, expected: data, marker: true}
	committed, ambiguous := false, false
	defer func() {
		if !committed && !ambiguous {
			var ce error
			if r.check() != nil || d.check() != nil {
				ce = errDestinationChanged
			} else if faults != nil && faults.cleanup != nil {
				ce = faults.cleanup(m)
			} else {
				ce = removeOutputMarker(m)
			}
			if ce != nil {
				err = errors.Join(err, fmt.Errorf("marker provisional cleanup: %w", ce))
			}
		}
		ce := f.Close()
		if !committed && ce != nil {
			err = errors.Join(err, fmt.Errorf("marker close: %w", ce))
		}
	}()
	write := f.Write
	if faults != nil && faults.write != nil {
		write = func(b []byte) (int, error) { return faults.write(f, b) }
	}
	n, e := write(data)
	if e != nil {
		return fmt.Errorf("marker write: %w", e)
	}
	if n != len(data) {
		return fmt.Errorf("marker write: %w", io.ErrShortWrite)
	}
	sync := f.Sync
	if faults != nil && faults.sync != nil {
		sync = func() error { return faults.sync(f) }
	}
	if e = sync(); e != nil {
		return fmt.Errorf("marker sync: %w", e)
	}
	if faults != nil && faults.readback != nil {
		if e = faults.readback(m); e != nil {
			return fmt.Errorf("marker readback: %w", e)
		}
	}
	if e = m.check(); e != nil {
		return fmt.Errorf("marker readback: %w", e)
	}
	if faults != nil && faults.beforeCommit != nil {
		faults.beforeCommit()
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	if e = checkPayload(); e != nil {
		return e
	}
	if e = m.check(); e != nil {
		return fmt.Errorf("marker precommit: %w", e)
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	commit := commitOutputMarker
	if faults != nil && faults.commit != nil {
		commit = faults.commit
	}
	if e = commit(m); e == nil {
		committed = true
		return nil
	}
	// Native collision is determinate: no replacement is permitted.
	if errors.Is(e, fs.ErrExist) {
		return fmt.Errorf("marker commit: %w", e)
	}
	// A returned error may be ambiguous. Only a matching held object at the
	// canonical name with verified bytes proves publication. Never delete
	// canonical or unknown objects, and distinguish unknown from failure.
	if m.checkIdentityAt(completionName) == nil {
		if m.checkBytes() == nil {
			committed = true
			return nil
		}
		ambiguous = true
		return errors.Join(errMarkerOutcomeUnknown, e)
	}
	if m.checkIdentity() == nil {
		return fmt.Errorf("marker commit: %w", e)
	}
	ambiguous = true
	return errors.Join(errMarkerOutcomeUnknown, e)
}

// All payloads are verified before the exclusive provisional marker creation.
// Partial owned output is deliberately preserved on failed/cancelled writes,
// never marked complete. This is not an atomic filesystem transaction.
func publishSecureOutput(ctx context.Context, r *secureOutputRoot, d *outputDir, contents map[string][]byte) error {
	return publishSecureOutputWith(ctx, r, d, contents, nil)
}

// The optional barrier is internal to deterministic regression tests.
func publishSecureOutputWith(ctx context.Context, r *secureOutputRoot, d *outputDir, contents map[string][]byte, beforeMarker func()) error {
	return publishSecureOutputWithFaults(ctx, r, d, contents, beforeMarker, nil)
}
func publishSecureOutputWithFaults(ctx context.Context, r *secureOutputRoot, d *outputDir, contents map[string][]byte, beforeMarker func(), faults *markerFaults) error {
	if e := r.check(); e != nil {
		return e
	}
	if e := d.check(); e != nil {
		return e
	}
	marker, ok := contents["generation.json"]
	if !ok {
		return errors.New("missing completion marker")
	}
	dirs := map[string]*outputDir{"": d}
	var held []*outputDir
	var files []*outputFile
	defer func() {
		for _, f := range files {
			_ = f.f.Close()
		}
		closeDirs(held)
	}()
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := r.check(); e != nil {
			return e
		}
		if e := d.check(); e != nil {
			return e
		}
		for _, child := range held {
			if e := child.check(); e != nil {
				return e
			}
		}
		return nil
	}
	write := func(p string, b []byte) error {
		if !safeGeneratedRef(p) {
			return errors.New("invalid output path")
		}
		if e := check(); e != nil {
			return e
		}
		parts := strings.Split(p, "/")
		parent := d
		for i, n := range parts[:len(parts)-1] {
			k := strings.Join(parts[:i+1], "/")
			child := dirs[k]
			if child == nil {
				var e error
				child, e = openOutputChild(parent, n, true)
				if e != nil {
					return errUnsafeChild
				}
				dirs[k] = child
				held = append(held, child)
			}
			parent = child
		}
		f, e := openOutputFile(parent, parts[len(parts)-1], true)
		if e != nil {
			return fmt.Errorf("exclusive output creation failed: %w", e)
		}
		entry := &outputFile{f: f, parent: parent, name: parts[len(parts)-1], expected: b}
		files = append(files, entry)
		n, e := f.Write(b)
		if e != nil {
			return e
		}
		if n != len(b) {
			return io.ErrShortWrite
		}
		if e = f.Sync(); e != nil {
			return e
		}
		return entry.check()
	}
	for _, name := range orderedFiles(contents) {
		if name == "generation.json" {
			continue
		}
		if e := write(name, contents[name]); e != nil {
			return e
		}
	}
	if e := check(); e != nil {
		return e
	}
	for _, f := range files {
		if e := f.check(); e != nil {
			return e
		}
	}
	if beforeMarker != nil {
		beforeMarker()
	}
	if e := check(); e != nil {
		return e
	}
	for _, f := range files {
		if e := f.check(); e != nil {
			return e
		}
	}
	// All checks and marker I/O precede the sole canonical-name commit.
	// No ordinary failure (including cancellation) is reported after success.
	return publishCompletion(ctx, r, d, marker, func() error {
		if e := check(); e != nil {
			return e
		}
		for _, f := range files {
			if e := f.check(); e != nil {
				return e
			}
		}
		return nil
	}, faults)
}
