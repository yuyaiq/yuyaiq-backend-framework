package secureconfig

import (
	"net"
	"net/netip"
	"strings"
)

type HostKind uint8

const (
	HostInvalid HostKind = iota
	HostName
	HostIP
)

// ClassifyHost accepts bare IP literals or ASCII DNS labels without resolution.
// Loopback names match only localhost, without a trailing dot.
func ClassifyHost(host string) (kind HostKind, loopback bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return HostInvalid, false
		}
		return HostIP, addr.Unmap().IsLoopback()
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return HostInvalid, false
	}
	numeric := true
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return HostInvalid, false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return HostInvalid, false
			}
		}
		lower := strings.ToLower(label)
		hex := strings.HasPrefix(lower, "0x") && len(lower) > 2 && strings.Trim(lower[2:], "0123456789abcdef") == ""
		numeric = numeric && (decimal(label) || hex)
	}
	if numeric {
		return HostInvalid, false
	}
	return HostName, strings.EqualFold(host, "localhost")
}

// Endpoint contains only validated host/port syntax. The Loopback bit is a
// syntactic classification, not proof of the actual peer.
type Endpoint struct {
	Host     string
	Port     uint16
	Loopback bool
}

func ParseEndpoint(field, value string) (Endpoint, error) {
	if !validField(field) {
		return Endpoint{}, issue(field, Invalid)
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return Endpoint{}, issue(field, Invalid)
	}
	kind, loopback := ClassifyHost(host)
	if kind == HostInvalid || strings.HasPrefix(value, "[") && (kind != HostIP || !strings.Contains(host, ":")) {
		return Endpoint{}, issue(field, Invalid)
	}
	n, code := parsePort(port)
	if code != "" {
		return Endpoint{}, issue(field, code)
	}
	return Endpoint{host, n, loopback}, nil
}

type Transport uint8

const (
	Plaintext Transport = iota + 1
	TLS
)

// RequireLoopbackPlaintext checks settings only. Use tlsconfig to establish
// and validate actual TLS; callers must not label a plaintext socket TLS.
func RequireLoopbackPlaintext(field, value string, transport Transport) error {
	ep, err := ParseEndpoint(field, value)
	if err != nil {
		return err
	}
	switch transport {
	case TLS:
		return nil
	case Plaintext:
		if ep.Loopback {
			return nil
		}
		return issue(field, PlaintextOutsideLoopback)
	default:
		return issue(field, Invalid)
	}
}
