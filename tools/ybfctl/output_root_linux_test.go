//go:build linux && !android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSecureOutputLinuxPermissionAndAncestorPolicy(t *testing.T) {
	root := t.TempDir()
	bad := filepath.Join(root, "bad")
	if e := os.Mkdir(bad, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(bad, 0777); e != nil {
		t.Fatal(e)
	}
	if r, e := openSecureOutputRoot(bad); e == nil {
		r.Close()
		t.Fatal("world-writable Linux root admitted")
	}
	if e := os.Chmod(bad, 0700); e != nil {
		t.Fatal(e)
	}
	sub := filepath.Join(bad, "sub")
	if e := os.Mkdir(sub, 0700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(root, "link")
	if e := os.Symlink(bad, link); e != nil {
		t.Fatal(e)
	}
	if r, e := openSecureOutputRoot(filepath.Join(link, "sub")); e == nil {
		r.Close()
		t.Fatal("symlink ancestor admitted")
	}
	if e := os.Chmod(bad, 0777); e != nil {
		t.Fatal(e)
	}
	if r, e := openSecureOutputRoot(sub); e == nil {
		r.Close()
		t.Fatal("untrusted writable ancestor admitted")
	}
	if e := os.Chmod(bad, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := openSecureOutputRoot(sub)
	if e != nil {
		t.Fatal("private Linux root rejected", e)
	}
	defer r.Close()
	if e = os.Rename(sub, filepath.Join(bad, "moved")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(sub, 0700); e != nil {
		t.Fatal(e)
	}
	if e = r.check(); e == nil {
		t.Fatal("replaced root not detected")
	}
}

func TestSecureOutputLinuxMountBoundary(t *testing.T) {
	base := outputIdentity{volume: 7, mount: 11}
	if !sameVolume(base, outputIdentity{volume: 7, mount: 11, file: [16]byte{1}}) ||
		sameVolume(base, outputIdentity{volume: 8, mount: 11}) ||
		sameVolume(base, outputIdentity{volume: 7, mount: 12}) {
		t.Fatal("device or mount identity predicate incorrect")
	}
	// A real alternate mount is sufficient to exercise the native guard;
	// never create mount namespaces, elevate, or claim a bind-mount test.
	root, e := os.Open("/")
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	rid, e := linuxIdentity(root)
	if e != nil {
		t.Fatal(e)
	}
	for _, parent := range []string{"/dev/shm", "/tmp"} {
		f, e := os.Open(parent)
		if e != nil {
			continue
		}
		id, e := linuxIdentity(f)
		f.Close()
		if e != nil || sameVolume(rid, id) {
			continue
		}
		d, e := os.MkdirTemp(parent, "ybf-real-mount-")
		if e != nil {
			continue
		}
		defer os.Remove(d)
		if q, e := openSecureOutputRoot(d); !errors.Is(e, errUnsupportedRoot) {
			if q != nil {
				q.Close()
			}
			t.Fatalf("actual alternate mount not rejected by mount guard: %v", e)
		}
		t.Log("actual distinct native mount rejected; bind fixture not executed")
		return
	}
	t.Skip("native alternate mount fixture unavailable; predicate only, bind NOT_VERIFIED")
}
