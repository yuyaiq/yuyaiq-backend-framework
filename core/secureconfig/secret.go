package secureconfig

import (
	"path/filepath"
	"strings"
)

const MaxSecretBytes = 1 << 20

type FileOptions struct {
	MaxBytes   int
	AllowEmpty bool
}

// ReadSecretFile returns caller-owned bytes without trimming or conversion.
// Use a trusted local mount and deployment-controlled parent directories.
// On unsupported systems it fails closed; see the YBF-004D specification.
func ReadSecretFile(field, path string, opts FileOptions) ([]byte, error) {
	if !validField(field) || opts.MaxBytes < 1 || opts.MaxBytes > MaxSecretBytes ||
		!filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(filepath.Separator) ||
		strings.ContainsFunc(path, func(r rune) bool { return r < 32 || r == 127 }) {
		return nil, issue(field, Invalid)
	}
	bytes, code := readSecretFile(path, opts)
	if code != "" {
		return nil, issue(field, code)
	}
	return bytes, nil
}
