//go:build linux && !android

package secureconfig

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSecretFile(t *testing.T) {
	root := t.TempDir()
	payload := []byte{32, 9, 'x', 0, 255, 13, 10, 32}
	valid := filepath.Join(root, "value")
	if err := os.WriteFile(valid, payload, 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(root, "empty")
	if err := os.WriteFile(empty, nil, 0400); err != nil {
		t.Fatal(err)
	}
	weak := filepath.Join(root, "weak")
	if err := os.WriteFile(weak, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(weak, 0644); err != nil {
		t.Fatal(err)
	}
	unread := filepath.Join(root, "unreadable")
	if err := os.WriteFile(unread, payload, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unread, 0); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(root, "link")
	if err := os.Symlink(valid, sym); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(root, "parent")
	if err := os.Symlink(root, parent); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path string
		max        int
		allow      bool
		want       []byte
		code       Code
	}{
		{"exact_binary_bytes", valid, len(payload), false, payload, ""},
		{"oversize", valid, len(payload) - 1, false, nil, TooLarge},
		{"invalid_max", valid, MaxSecretBytes + 1, false, nil, Invalid},
		{"missing", filepath.Join(root, "missing"), 128, false, nil, Unavailable},
		{"group_or_other", weak, 128, false, nil, UnsafeFile},
		{"owner_not_readable", unread, 128, false, nil, UnsafeFile},
		{"directory", root, 128, false, nil, UnsafeFile},
		{"empty_forbidden", empty, 128, false, nil, Empty},
		{"empty_allowed", empty, 128, true, []byte{}, ""},
		{"symlink", sym, 128, false, nil, UnsafeFile},
		{"symlink_ancestor", filepath.Join(parent, "value"), 128, false, nil, UnsafeFile},
		{"fifo", fifo, 128, false, nil, UnsafeFile},
		{"device", "/dev/null", 128, false, nil, UnsafeFile},
		{"relative", "path", 128, false, nil, Invalid},
		{"not_normalized", root + "/../x", 128, false, nil, Invalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			type result struct {
				got []byte
				err error
			}
			done := make(chan result, 1)
			go func() {
				v, e := ReadSecretFile("LAB_FILE", c.path, FileOptions{MaxBytes: c.max, AllowEmpty: c.allow})
				done <- result{v, e}
			}()
			select {
			case r := <-done:
				if c.code == "" {
					if r.err != nil || !bytes.Equal(r.got, c.want) || r.got == nil {
						t.Fatalf("read failed: %v", r.err)
					}
					return
				}
				var i Issue
				if r.got != nil || !errors.As(r.err, &i) || i.Code() != c.code || i.Field() != "LAB_FILE" || strings.Contains(r.err.Error(), c.path) || errors.Unwrap(r.err) != nil {
					t.Fatalf("expected sanitized %s; got %v", c.code, r.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("unbounded read of a local fixture")
			}
		})
	}
}

func TestPinnedDescriptorSurvivesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	b, code := readPinnedSecret(fd, FileOptions{MaxBytes: 10})
	if string(b) != "first" || code != "" {
		t.Fatalf("wrong pinned file: %v", code)
	}
}

func TestSecretDescriptorsClosed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "owned")
	empty := filepath.Join(root, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range entries {
			target, _ := os.Readlink("/proc/self/fd/" + f.Name())
			if target == root || target == path || target == empty {
				n++
			}
		}
		return n
	}
	for range 64 {
		if _, err := ReadSecretFile("F", empty, FileOptions{MaxBytes: 16}); err == nil {
			t.Fatal("empty accepted")
		}
		if _, err := ReadSecretFile("F", path, FileOptions{MaxBytes: 16}); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSecretFile("F", path, FileOptions{MaxBytes: 1}); err == nil {
			t.Fatal("bound not enforced")
		}
		if _, err := ReadSecretFile("F", root+"/missing", FileOptions{MaxBytes: 16}); err == nil {
			t.Fatal("missing file accepted")
		}
	}
	if n := count(); n != 0 {
		t.Fatalf("leaked %d descriptors", n)
	}
}

func TestSecretRejectsSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	ln, err := net.Listen("unix", path)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skip("Unix socket creation denied in Linux sandbox")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var i Issue
	if b, err := ReadSecretFile("F", path, FileOptions{MaxBytes: 16}); b != nil || !errors.As(err, &i) || i.Code() != UnsafeFile {
		t.Fatal("socket accepted")
	}
}
