//go:build linux && !android

package secureconfig

import (
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Linux O_PATH pins an inode without opening its device/FIFO data stream.
const oPath = 0x200000
const directoryFlags = oPath | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func openCode(err error) Code {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return UnsafeFile
	}
	return Unavailable
}

func acceptable(s syscall.Stat_t) bool {
	return s.Mode&syscall.S_IFMT == syscall.S_IFREG && s.Mode&07000 == 0 && s.Mode&0400 != 0 && s.Mode&0077 == 0 && s.Uid == uint32(os.Geteuid())
}

func readSecretFile(path string, opts FileOptions) ([]byte, Code) {
	parts := strings.Split(path[1:], "/")
	dir, err := syscall.Open("/", directoryFlags, 0)
	if err != nil {
		return nil, openCode(err)
	}
	defer func() { _ = syscall.Close(dir) }()
	for _, part := range parts[:len(parts)-1] {
		next, err := syscall.Openat(dir, part, directoryFlags, 0)
		if err != nil {
			return nil, openCode(err)
		}
		_ = syscall.Close(dir)
		dir = next
	}
	pinned, err := syscall.Openat(dir, parts[len(parts)-1], oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, openCode(err)
	}
	defer syscall.Close(pinned)
	return readPinnedSecret(pinned, opts)
}

func readPinnedSecret(pinned int, opts FileOptions) ([]byte, Code) {
	var st syscall.Stat_t
	if err := syscall.Fstat(pinned, &st); err != nil {
		return nil, Unavailable
	}
	if !acceptable(st) {
		return nil, UnsafeFile
	}
	if st.Size < 0 || st.Size > int64(opts.MaxBytes) {
		return nil, TooLarge
	}

	// Reopen our still-live descriptor, not the user-supplied pathname.
	fd, err := syscall.Open("/proc/self/fd/"+strconv.Itoa(pinned), syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, openCode(err)
	}
	f := os.NewFile(uintptr(fd), "secret")
	defer f.Close()
	var before, after syscall.Stat_t
	if err = syscall.Fstat(fd, &before); err != nil {
		return nil, Unavailable
	}
	if !acceptable(before) || st.Dev != before.Dev || st.Ino != before.Ino {
		return nil, UnsafeFile
	}
	if before.Size < 0 || before.Size > int64(opts.MaxBytes) {
		return nil, TooLarge
	}

	// Allocate once within the declared bound. The extra byte detects growth.
	data := make([]byte, int(before.Size)+1)
	n, err := io.ReadFull(f, data)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		clear(data)
		return nil, Unavailable
	}
	if n > opts.MaxBytes {
		clear(data)
		return nil, TooLarge
	}
	if syscall.Fstat(fd, &after) != nil {
		clear(data)
		return nil, Unavailable
	}
	if !acceptable(after) || before.Size != after.Size || int64(n) != before.Size ||
		before.Mtim != after.Mtim || before.Ctim != after.Ctim || before.Mode != after.Mode {
		clear(data)
		return nil, Changed
	}
	if n == 0 && !opts.AllowEmpty {
		return nil, Empty
	}
	return data[:n:n], ""
}
