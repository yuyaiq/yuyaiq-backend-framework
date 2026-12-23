//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func setFixtureACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, e := windows.SecurityDescriptorFromString(sddl)
	if e != nil {
		t.Fatal("fixture descriptor", e)
	}
	acl, _, e := sd.DACL()
	if e != nil {
		t.Fatal("fixture DACL", e)
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); e != nil {
		t.Fatal("fixture ACL application", e)
	}
}
func TestSecureOutputWindowsACLAndJunction(t *testing.T) {
	r, base := testOutputRoot(t)
	user, e := winUser()
	if e != nil {
		t.Fatal(e)
	}
	safe := "D:P(A;OICI;FA;;;" + user + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	for _, tc := range []struct{ name, ace string }{
		{"broad-write", "(A;OICI;GW;;;WD)"},
		{"delete-child", "(A;;0x00000040;;;AU)"},
		{"write-dacl", "(A;;0x00040000;;;BU)"},
		{"inherit-write", "(A;OICIIO;GW;;;WD)"},
		{"custom-untrusted", "(A;;0x00000002;;;S-1-5-21-1-2-3-9999)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(base, tc.name)
			if e := os.Mkdir(path, 0700); e != nil {
				t.Fatal(e)
			}
			defer setFixtureACL(t, path, safe)
			setFixtureACL(t, path, safe+tc.ace)
			if q, e := openSecureOutputRoot(path); e == nil {
				q.Close()
				t.Fatal("dangerous DACL admitted")
			}
		})
	}
	path := filepath.Join(base, "read-only-group")
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	setFixtureACL(t, path, safe+"(A;OICI;GRGX;;;BU)")
	q, e := openSecureOutputRoot(path)
	if e != nil {
		t.Fatal("read-only ACL rejected", e)
	}
	q.Close()
	// Canonical spelling is not identity; ordinary spelling aliases resolve
	// to the same verified directory, but reparse components never do.
	alias := strings.ToLower(base[:1]) + base[1:]
	q, e = openSecureOutputRoot(alias)
	if e != nil {
		t.Fatal("drive spelling alias rejected", e)
	}
	if q.dir.id != r.dir.id {
		t.Fatal("drive alias changed identity")
	}
	q.Close()
	outside := t.TempDir()
	junction := filepath.Join(base, "junction")
	if out, e := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", junction, outside).CombinedOutput(); e != nil {
		t.Fatalf("junction fixture failed (%d bytes): %v", len(out), e)
	}
	defer os.Remove(junction)
	if q, e := openSecureOutputRoot(junction); e == nil {
		q.Close()
		t.Fatal("junction root accepted")
	}
	if _, e := r.inspect("junction", false); e == nil {
		t.Fatal("junction destination accepted")
	}
	if _, e := os.Stat(filepath.Join(outside, "generation.json")); !os.IsNotExist(e) {
		t.Fatal("outside modified")
	}
	for _, bad := range []string{"C:relative", `\\server\share\x`, `\\?\C:\x`, `C:\x:stream`, `C:\a\..\b`, `C:\CON`, `C:\foo.`} {
		if q, e := openSecureOutputRoot(bad); e == nil {
			q.Close()
			t.Fatal("ambiguous path accepted")
		}
	}
}
