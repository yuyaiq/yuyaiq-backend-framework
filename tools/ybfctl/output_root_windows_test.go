//go:build windows

package main

import (
	"errors"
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
		{"write-owner", "(A;;0x00080000;;;BU)"},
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

func TestSecureOutputWindowsNullDACLAndOwner(t *testing.T) {
	_, base := testOutputRoot(t)
	user, e := winUser()
	if e != nil {
		t.Fatal(e)
	}
	safe := "D:P(A;OICI;FA;;;" + user + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	t.Run("null-dacl", func(t *testing.T) {
		p := filepath.Join(base, "null-dacl")
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		defer setFixtureACL(t, p, safe)
		if e := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil); e != nil {
			t.Fatal("null DACL fixture", e)
		}
		sd, e := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if e != nil {
			t.Fatal(e)
		}
		acl, _, e := sd.DACL()
		if e != nil || acl != nil {
			t.Fatal("fixture did not have null DACL", e)
		}
		q, e := openSecureOutputRoot(p)
		if q != nil {
			q.Close()
		}
		if !errors.Is(e, errUnsafeRoot) {
			t.Fatal("null DACL not denied by policy", e)
		}
	})
	t.Run("untrusted-owner", func(t *testing.T) {
		p := filepath.Join(base, "untrusted-owner")
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		setFixtureACL(t, p, safe)
		sd, e := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if e != nil {
			t.Fatal(e)
		}
		old, _, e := sd.Owner()
		if e != nil || old == nil {
			t.Fatal("fixture owner", e)
		}
		old, e = windows.StringToSid(old.String())
		if e != nil {
			t.Fatal(e)
		}
		untrusted, e := windows.StringToSid("S-1-5-32-545")
		if e != nil {
			t.Fatal(e)
		}
		if winTrusted(untrusted.String(), user, false) {
			t.Fatal("fixture SID unexpectedly trusted")
		}
		e = windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, untrusted, nil, nil, nil)
		if errors.Is(e, windows.ERROR_INVALID_OWNER) || errors.Is(e, windows.ERROR_PRIVILEGE_NOT_HELD) || errors.Is(e, windows.ERROR_ACCESS_DENIED) {
			t.Skip("native untrusted-owner fixture NOT_VERIFIED: ordinary token cannot assign owner")
		}
		if e != nil {
			t.Fatal(e)
		}
		defer func() {
			if e := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, old, nil, nil, nil); e != nil {
				t.Fatal("restore test fixture owner", e)
			}
		}()
		sd, e = windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if e != nil {
			t.Fatal(e)
		}
		got, _, e := sd.Owner()
		if e != nil || got == nil || got.String() != untrusted.String() {
			t.Fatal("untrusted owner not applied", e)
		}
		q, e := openSecureOutputRoot(p)
		if q != nil {
			q.Close()
		}
		if !errors.Is(e, errUnsafeRoot) {
			t.Fatal("untrusted owner not denied by policy", e)
		}
	})
}

func TestSecureOutputWindowsAncestorLease(t *testing.T) {
	base := t.TempDir()
	ancestor := filepath.Join(base, "ancestor")
	if e := os.Mkdir(ancestor, 0700); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(ancestor, "root")
	if e := os.Mkdir(root, 0700); e != nil {
		t.Fatal(e)
	}
	r, e := openSecureOutputRoot(root)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	d, e := r.reserve("app", nil)
	if e != nil {
		t.Fatal(e)
	}
	defer d.close()
	moved := filepath.Join(base, "moved")
	sentinel := filepath.Join(base, "sentinel")
	if e = os.WriteFile(sentinel, []byte("outside"), 0600); e != nil {
		t.Fatal(e)
	}
	e = os.Rename(ancestor, moved)
	if e == nil {
		if e = os.MkdirAll(root, 0700); e != nil {
			t.Fatal(e)
		}
		if e = r.check(); e == nil {
			t.Fatal("substituted ancestor undetected")
		}
		if e = publishSecureOutput(t.Context(), r, d, map[string][]byte{"p": []byte("new"), completionName: []byte("{}")}); e == nil {
			t.Fatal("substituted ancestor accepted")
		}
		if _, e = os.Stat(filepath.Join(root, "app")); !os.IsNotExist(e) {
			t.Fatal("replacement modified", e)
		}
	} else {
		if !errors.Is(e, windows.ERROR_SHARING_VIOLATION) && !errors.Is(e, windows.ERROR_ACCESS_DENIED) {
			t.Fatal("unexpected ancestor rename failure", e)
		}
		if e = r.check(); e != nil {
			t.Fatal("lease refusal changed original", e)
		}
		if _, e = os.Stat(moved); !os.IsNotExist(e) {
			t.Fatal("denied rename changed path", e)
		}
		if e = publishSecureOutput(t.Context(), r, d, map[string][]byte{"p": []byte("old"), completionName: []byte("{}")}); e != nil {
			t.Fatal("held original unusable", e)
		}
	}
	b, e := os.ReadFile(sentinel)
	if e != nil || string(b) != "outside" {
		t.Fatal("outside sentinel changed", e)
	}
}
