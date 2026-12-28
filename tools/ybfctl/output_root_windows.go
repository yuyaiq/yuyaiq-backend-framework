//go:build windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winDeleteChild    = 0x40
	winFileMutate     = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | winDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	winAncestorMutate = windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | winDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	winRead           = windows.FILE_GENERIC_READ | windows.GENERIC_READ | windows.GENERIC_ALL
	winShare          = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE // no delete sharing
	winDirAccess      = windows.FILE_GENERIC_READ | windows.FILE_EXECUTE
)

func safeOutputComponent(n string) bool {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\:\x00<>|?*\"") || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") {
		return false
	}
	for _, c := range n {
		if c < 32 || c == 127 {
			return false
		}
	}
	base := strings.ToUpper(strings.SplitN(n, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" {
		return false
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		switch strings.TrimPrefix(strings.TrimPrefix(base, "COM"), "LPT") {
		case "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}
func outputPath(path string) (string, error) {
	if path == "" || strings.HasPrefix(path, "\\") || strings.HasPrefix(path, "/") {
		return "", errUnsafeRoot
	}
	v := filepath.VolumeName(path)
	if v != "" && (len(v) != 2 || v[1] != ':' || !filepath.IsAbs(path)) {
		return "", errUnsafeRoot
	}
	raw := strings.TrimPrefix(path, v)
	raw = strings.TrimLeft(raw, "\\/")
	if raw != "." {
		for _, p := range strings.FieldsFunc(raw, func(c rune) bool { return c == '\\' || c == '/' }) {
			if !safeOutputComponent(p) {
				return "", errUnsafeRoot
			}
		}
	}
	a, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	v = filepath.VolumeName(a)
	if len(v) != 2 || !filepath.IsAbs(a) || strings.HasPrefix(a, "\\") {
		return "", errUnsafeRoot
	}
	return a, nil
}

type winID struct {
	volume uint64
	file   [16]byte
}
type winTag struct{ attrs, tag uint32 }

func winIdentity(h windows.Handle, directory bool) (outputIdentity, error) {
	var tag winTag
	if e := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); e != nil {
		return outputIdentity{}, errUnsupportedRoot
	}
	if tag.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (tag.attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return outputIdentity{}, errUnsafeChild
	}
	var id winID
	if e := windows.GetFileInformationByHandleEx(h, windows.FileIdInfo, (*byte)(unsafe.Pointer(&id)), uint32(unsafe.Sizeof(id))); e != nil || id.file == ([16]byte{}) {
		return outputIdentity{}, errUnsupportedRoot
	}
	return outputIdentity{volume: id.volume, file: id.file}, nil
}
func winUser() (string, error) {
	u, e := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if e != nil || u.User.Sid == nil {
		return "", errUnsafeRoot
	}
	return u.User.Sid.String(), nil
}
func winTrusted(sid, user string, ancestor bool) bool {
	if sid == user || sid == "S-1-5-18" || sid == "S-1-5-32-544" {
		return true
	}
	// TrustedInstaller is a trusted system owner on an ancestor, not a user-output principal.
	return ancestor && sid == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
}
func winDACL(h windows.Handle, strict, ancestor, privateFile bool) error {
	user, e := winUser()
	if e != nil {
		return e
	}
	sd, e := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil || sd == nil || !sd.IsValid() {
		return errUnsafeRoot
	}
	owner, _, e := sd.Owner()
	if e != nil || owner == nil || !winTrusted(owner.String(), user, ancestor) {
		return errUnsafeRoot
	}
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > 4096 {
		return errUnsafeRoot
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if e := windows.GetAce(acl, i, &ace); e != nil || ace == nil {
			return errUnsafeRoot
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceType != windows.ACCESS_DENIED_ACE_TYPE {
			return errUnsafeRoot
		}
		// The SID starts after header+mask. Bound its subauthority count within the ACE.
		offset := unsafe.Offsetof(ace.SidStart)
		if uintptr(ace.Header.AceSize) < offset+8 {
			return errUnsafeRoot
		}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&ace.SidStart)), int(uintptr(ace.Header.AceSize)-offset))
		if raw[1] > 15 || 8+int(raw[1])*4 > len(raw) {
			return errUnsafeRoot
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return errUnsafeRoot
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		s := sid.String()
		inheritOnly := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0
		if winTrusted(s, user, ancestor) {
			continue
		}
		if s == "S-1-3-0" && inheritOnly {
			continue
		} // creator owner of newly-created private objects
		mask := uint32(ace.Mask)
		risky := uint32(winFileMutate)
		if ancestor && !strict {
			risky = winAncestorMutate
			if inheritOnly {
				continue
			}
		}
		if privateFile {
			risky |= winRead
		}
		if mask&risky != 0 {
			return errUnsafeRoot
		}
	}
	return nil
}
func winLocal(h windows.Handle, volume string) error {
	ptr, e := windows.UTF16PtrFromString(volume + "\\")
	if e != nil || windows.GetDriveType(ptr) != windows.DRIVE_FIXED {
		return errUnsupportedRoot
	}
	var fsname [32]uint16
	var flags uint32
	if e = windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, &fsname[0], uint32(len(fsname))); e != nil || windows.UTF16ToString(fsname[:]) != "NTFS" || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errUnsupportedRoot
	}
	return nil
}
func checkOutputDir(d *outputDir, strict, ancestor bool) error {
	h := windows.Handle(d.file.Fd())
	id, e := winIdentity(h, true)
	if e != nil || id != d.id {
		return errRootChanged
	}
	return winDACL(h, strict, ancestor, false)
}
func winDirectory(h windows.Handle, parent *outputDir, name string, strict bool) (*outputDir, error) {
	id, e := winIdentity(h, true)
	if e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	d := &outputDir{file: os.NewFile(uintptr(h), name), id: id, parent: parent, name: name}
	if e = checkOutputDir(d, strict, !strict); e != nil {
		d.close()
		return nil, e
	}
	return d, nil
}
func winMapError(e error) error {
	if errors.Is(e, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(e, windows.STATUS_OBJECT_PATH_NOT_FOUND) || errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
		return fs.ErrNotExist
	}
	if errors.Is(e, windows.STATUS_OBJECT_NAME_COLLISION) || errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
		return fs.ErrExist
	}
	return e
}
func winPrivateSD(directory bool) (*windows.SECURITY_DESCRIPTOR, error) {
	u, e := winUser()
	if e != nil {
		return nil, e
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	// Protected DACL is specified only on newly created objects, never on caller directories.
	return windows.SecurityDescriptorFromString("D:P(A;" + flags + ";FA;;;" + u + ")(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)")
}
func winOpenAt(parent *outputDir, name string, create, directory bool) (windows.Handle, error) {
	return winOpenAtPolicy(parent, name, create, directory, false)
}
func winOpenAtPolicy(parent *outputDir, name string, create, directory, marker bool) (windows.Handle, error) {
	s, e := windows.NewNTUnicodeString(name)
	if e != nil {
		return windows.InvalidHandle, e
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(parent.file.Fd()), ObjectName: s, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var sd *windows.SECURITY_DESCRIPTOR
	disposition := uint32(windows.FILE_OPEN)
	options := uint32(windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	access := uint32(windows.FILE_GENERIC_READ)
	attrs := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if directory {
		access = winDirAccess
	}
	if create {
		disposition = windows.FILE_CREATE
		sd, e = winPrivateSD(directory)
		if e != nil {
			return windows.InvalidHandle, e
		}
		oa.SecurityDescriptor = sd
		if directory {
			options |= windows.FILE_DIRECTORY_FILE
			attrs = windows.FILE_ATTRIBUTE_DIRECTORY
		} else {
			options |= windows.FILE_NON_DIRECTORY_FILE
			access |= windows.FILE_GENERIC_WRITE
		}
	}
	share := uint32(winShare)
	if marker {
		if create {
			// Only our exclusive provisional marker needs DELETE for native
			// rename/disposition. Keep its no-delete lease.
			access |= windows.DELETE
		} else {
			// Verification reads must share the held marker's DELETE access.
			share |= windows.FILE_SHARE_DELETE
		}
	}
	var h windows.Handle
	e = windows.NtCreateFile(&h, access, &oa, &windows.IO_STATUS_BLOCK{}, nil, attrs, share, disposition, options, 0, 0)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(s)
	runtime.KeepAlive(parent)
	if e != nil {
		return windows.InvalidHandle, winMapError(e)
	}
	return h, nil
}
func openOutputChain(path string) (chain []*outputDir, err error) {
	v := filepath.VolumeName(path)
	rest := strings.TrimLeft(strings.TrimPrefix(path, v), "\\/")
	if rest == "" {
		return nil, errUnsafeRoot
	}
	ptr, e := windows.UTF16PtrFromString(v + "\\")
	if e != nil {
		return nil, errUnsafeRoot
	}
	h, e := windows.CreateFile(ptr, winDirAccess, winShare, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, errUnsafeRoot
	}
	if e = winLocal(h, v); e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	root, e := winDirectory(h, nil, v, false)
	if e != nil {
		return nil, e
	}
	chain = []*outputDir{root}
	defer func() {
		if err != nil {
			closeDirs(chain)
		}
	}()
	parts := strings.FieldsFunc(rest, func(c rune) bool { return c == '\\' || c == '/' })
	for i, name := range parts {
		if !safeOutputComponent(name) {
			return chain, errUnsafeRoot
		}
		parent := chain[len(chain)-1]
		h, e = winOpenAt(parent, name, false, true)
		if e != nil {
			return chain, errUnsafeRoot
		}
		d, e := winDirectory(h, parent, name, i == len(parts)-1)
		if e != nil {
			return chain, e
		}
		chain = append(chain, d)
		if !sameVolume(d.id, parent.id) {
			return chain, errUnsupportedRoot
		}
	}
	return chain, nil
}
func openOutputChild(parent *outputDir, name string, create bool) (*outputDir, error) {
	if name != "." && !safeOutputComponent(name) || create && name == "." {
		return nil, errUnsafeChild
	}
	if e := checkOutputDir(parent, true, false); e != nil {
		return nil, e
	}
	h, e := winOpenAt(parent, name, create, true)
	if e != nil {
		return nil, e
	}
	d, e := winDirectory(h, parent, name, true)
	if e != nil {
		return nil, e
	}
	if !sameVolume(d.id, parent.id) {
		d.close()
		return nil, errUnsupportedRoot
	}
	return d, nil
}
func openOutputFile(parent *outputDir, name string, create bool) (*os.File, error) {
	if !safeOutputComponent(name) {
		return nil, errUnsafeChild
	}
	h, e := winOpenAt(parent, name, create, false)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), name)
	if e = checkOutputFile(f, parent); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func checkOutputFile(f *os.File, parent *outputDir) error {
	h := windows.Handle(f.Fd())
	id, e := winIdentity(h, false)
	if e != nil || !sameVolume(id, parent.id) {
		return errUnsafeChild
	}
	var bi windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(h, &bi); e != nil || bi.NumberOfLinks != 1 {
		return errUnsafeChild
	}
	return winDACL(h, true, false, true)
}

func openOutputMarker(parent *outputDir, name string, create bool) (*os.File, error) {
	if !safeOutputComponent(name) {
		return nil, errUnsafeChild
	}
	h, e := winOpenAtPolicy(parent, name, create, false, true)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(h), name)
	if e = checkOutputFile(f, parent); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

// Native FILE_RENAME_INFORMATION with ReplaceIfExists=0. The relative target
// is a fixed simple component in the held destination; no path fallback.
type winMarkerRename struct {
	replace byte
	root    windows.Handle
	length  uint32
	name    [128]uint16
}

func commitOutputMarker(marker *outputFile) error {
	return commitOutputMarkerAs(marker, completionName)
}
func commitOutputMarkerAs(marker *outputFile, target string) error {
	if !safeOutputComponent(target) {
		return errUnsafeChild
	}
	info := winMarkerRename{root: windows.Handle(marker.parent.file.Fd())}
	name, e := windows.UTF16FromString(target)
	if e != nil || len(name) > len(info.name) {
		return errUnsafeChild
	}
	copy(info.name[:], name)
	info.length = uint32((len(name) - 1) * 2)
	e = windows.NtSetInformationFile(windows.Handle(marker.f.Fd()), &windows.IO_STATUS_BLOCK{}, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), windows.FileRenameInformation)
	runtime.KeepAlive(marker)
	return winMapError(e)
}
func removeOutputMarker(marker *outputFile) error {
	if e := marker.checkIdentity(); e != nil {
		return e
	}
	// Delete only the exact held provisional file; closing it completes
	// disposition. No canonical-name/path deletion, even on error.
	disposition := byte(1)
	e := windows.NtSetInformationFile(windows.Handle(marker.f.Fd()), &windows.IO_STATUS_BLOCK{}, &disposition, 1, windows.FileDispositionInformation)
	runtime.KeepAlive(marker)
	return e
}
