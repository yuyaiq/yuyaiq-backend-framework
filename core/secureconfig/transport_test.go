package secureconfig_test

import (
	"crypto/tls"
	"errors"
	"testing"

	sc "github.com/yuyaiq/yuyaiq-backend-framework/core/secureconfig"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/tlsconfig"
)

func TestHostClassification(t *testing.T) {
	cases := []struct {
		name, host string
		kind       sc.HostKind
		loop       bool
	}{
		{"ipv4", "127.15.0.25", sc.HostIP, true}, {"ipv6", "::1", sc.HostIP, true}, {"mapped", "::ffff:127.0.0.1", sc.HostIP, true},
		{"localhost", "LOCALHOST", sc.HostName, true}, {"qualified", "localhost.", sc.HostName, false}, {"arbitrary", "service.internal", sc.HostName, false},
		{"ipv4_wildcard", "0.0.0.0", sc.HostIP, false}, {"ipv6_wildcard", "::", sc.HostIP, false}, {"private", "10.0.0.1", sc.HostIP, false}, {"public", "198.51.100.22", sc.HostIP, false},
		{"legacy_ipv4", "127.1", sc.HostInvalid, false}, {"legacy_hex", "0x7f000001", sc.HostInvalid, false}, {"legacy_zero", "0177.0.0.1", sc.HostInvalid, false},
		{"zone", "::1%lo", sc.HostInvalid, false}, {"userinfo", "user@localhost", sc.HostInvalid, false}, {"empty", "", sc.HostInvalid, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k, l := sc.ClassifyHost(c.host)
			if k != c.kind || l != c.loop {
				t.Fatalf("kind=%v loopback=%v", k, l)
			}
		})
	}
}

func TestEndpointAndPolicy(t *testing.T) {
	for _, s := range []string{"::1:80", "[localhost]:80", "[127.1.0.1]:80", "[::1]:0", "localhost:65536", ":80", "http://localhost:80", " localhost:80", "localhost:80/", "localhost:80:81"} {
		if _, err := sc.ParseEndpoint("ADDRESS", s); err == nil {
			t.Fatal("invalid endpoint accepted")
		}
	}
	ep, err := sc.ParseEndpoint("ADDRESS", "[::1]:65535")
	if err != nil || ep.Port != 65535 || ep.Host != "::1" || !ep.Loopback {
		t.Fatal("valid IPv6 rejected", err)
	}
	for _, v := range []string{"127.0.0.1:81", "[::1]:81", "localhost:81"} {
		if err := sc.RequireLoopbackPlaintext("ADDRESS", v, sc.Plaintext); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"0.0.0.0:81", "[::]:81", "10.0.0.1:81", "example.test:81"} {
		var issue sc.Issue
		err := sc.RequireLoopbackPlaintext("ADDRESS", v, sc.Plaintext)
		if !errors.As(err, &issue) || issue.Code() != sc.PlaintextOutsideLoopback {
			t.Fatal("wrong rejection", err)
		}
	}
	if sc.RequireLoopbackPlaintext("ADDRESS", "service.test:443", 0) == nil || sc.RequireLoopbackPlaintext("ADDRESS", "service.test:443", sc.TLS) != nil {
		t.Fatal("wrong TLS mode decision")
	}
	conf, err := tlsconfig.Client(tlsconfig.ClientConfig{ServerName: "service.test"})
	if err != nil || conf.InsecureSkipVerify || conf.MinVersion != tls.VersionTLS13 {
		t.Fatal("native TLS contract not retained", err)
	}
}
