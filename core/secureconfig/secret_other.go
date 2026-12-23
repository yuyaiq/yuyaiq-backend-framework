//go:build !linux || android

package secureconfig

func readSecretFile(string, FileOptions) ([]byte, Code) { return nil, Unsupported }
