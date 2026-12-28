//go:build linux && !android

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func safeOutputComponent(n string) bool {
	return n != "" && n != "." && n != ".." && !strings.ContainsAny(n, "/\\\x00")
}
func outputPath(path string) (string, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return "", errUnsafeRoot
	}
	for _, p := range strings.Split(path, "/") {
		if p == ".." {
			return "", errUnsafeRoot
		}
	}
	return filepath.Abs(path)
}
func linuxIdentity(f *os.File) (outputIdentity, error) {
	var st unix.Statx_t
	e := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st)
	if e != nil || st.Mask&(unix.STATX_INO|unix.STATX_MNT_ID) != (unix.STATX_INO|unix.STATX_MNT_ID) {
		return outputIdentity{}, errUnsupportedRoot
	}
	id := outputIdentity{volume: uint64(st.Dev_major)<<32 | uint64(st.Dev_minor), mount: st.Mnt_id}
	binary.LittleEndian.PutUint64(id.file[:8], st.Ino)
	return id, nil
}
func linuxLocal(f *os.File) error {
	var s unix.Statfs_t
	if e := unix.Fstatfs(int(f.Fd()), &s); e != nil {
		return errUnsupportedRoot
	}
	switch uint64(s.Type) {
	case 0xef53, 0x58465342, 0x9123683e, 0x01021994, 0x794c7630:
		return nil
	}
	return errUnsupportedRoot
}
func linuxTrusted(st *unix.Stat_t) bool { return st.Uid == 0 || st.Uid == uint32(os.Geteuid()) }
func checkOutputDir(d *outputDir, strict, ancestor bool) error {
	var st unix.Stat_t
	if e := unix.Fstat(int(d.file.Fd()), &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || !linuxTrusted(&st) {
		return errUnsafeRoot
	}
	if st.Mode&0022 != 0 {
		if strict || !ancestor || st.Mode&unix.S_ISVTX == 0 {
			return errUnsafeRoot
		}
	}
	id, e := linuxIdentity(d.file)
	if e != nil || id != d.id {
		return errRootChanged
	}
	return nil
}
func linuxDirectory(fd int, parent *outputDir, name string, strict bool) (*outputDir, error) {
	f := os.NewFile(uintptr(fd), name)
	id, e := linuxIdentity(f)
	if e != nil {
		f.Close()
		return nil, e
	}
	d := &outputDir{file: f, id: id, parent: parent, name: name}
	if e = checkOutputDir(d, strict, !strict); e != nil {
		d.close()
		return nil, e
	}
	return d, nil
}

const linuxDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func openOutputChain(path string) (chain []*outputDir, err error) {
	if path == "/" {
		return nil, errUnsafeRoot
	}
	fd, e := unix.Open("/", linuxDirFlags, 0)
	if e != nil {
		return nil, errUnsafeRoot
	}
	r, e := linuxDirectory(fd, nil, "/", false)
	if e != nil {
		return nil, e
	}
	chain = []*outputDir{r}
	defer func() {
		if err != nil {
			closeDirs(chain)
		}
	}()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, name := range parts {
		if !safeOutputComponent(name) {
			return chain, errUnsafeRoot
		}
		parent := chain[len(chain)-1]
		fd, e = unix.Openat(int(parent.file.Fd()), name, linuxDirFlags, 0)
		if e != nil {
			return chain, errUnsafeRoot
		}
		child, e := linuxDirectory(fd, parent, name, i == len(parts)-1)
		if e != nil {
			return chain, e
		}
		chain = append(chain, child)
		if !sameVolume(child.id, parent.id) {
			return chain, errUnsupportedRoot
		}
	}
	if e := linuxLocal(chain[len(chain)-1].file); e != nil {
		return chain, e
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
	if create {
		if e := unix.Mkdirat(int(parent.file.Fd()), name, 0700); e != nil {
			return nil, e
		}
	}
	fd, e := unix.Openat(int(parent.file.Fd()), name, linuxDirFlags, 0)
	if e != nil {
		return nil, e
	}
	d, e := linuxDirectory(fd, parent, name, true)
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
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	if create {
		flags = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_CREAT | unix.O_EXCL
	}
	fd, e := unix.Openat(int(parent.file.Fd()), name, flags, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	if e = checkOutputFile(f, parent); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func checkOutputFile(f *os.File, parent *outputDir) error {
	var st unix.Stat_t
	if e := unix.Fstat(int(f.Fd()), &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return errors.New("unsafe output file")
	}
	id, e := linuxIdentity(f)
	if e != nil || !sameVolume(id, parent.id) {
		return errUnsupportedRoot
	}
	return nil
}

// Marker creation and re-opening use the same native no-follow file policy.
func openOutputMarker(parent *outputDir, name string, create bool) (*os.File, error) {
	return openOutputFile(parent, name, create)
}
func commitOutputMarker(marker *outputFile) error {
	return commitOutputMarkerAs(marker, completionName)
}
func commitOutputMarkerAs(marker *outputFile, name string) error {
	if !safeOutputComponent(name) {
		return errUnsafeChild
	}
	fd := int(marker.parent.file.Fd())
	return unix.Renameat2(fd, marker.name, fd, name, unix.RENAME_NOREPLACE)
}
func removeOutputMarker(marker *outputFile) error {
	if e := marker.checkIdentity(); e != nil {
		return e
	}
	return unix.Unlinkat(int(marker.parent.file.Fd()), marker.name, 0)
}
