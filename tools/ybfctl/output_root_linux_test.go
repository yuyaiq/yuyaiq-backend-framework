//go:build linux && !android

package main

import (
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
