package httpsecurity

import (
	"net/http"
	"testing"
	"time"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

// A functional proxy fixture on localhost alone cannot prove this invariant:
// net/http's environment proxy function exempts loopback destinations.
func TestTransportHasNoProxyResolver(t *testing.T) {
	a, err := New(Config{Origin: "https://authority.invalid", Authority: "issuer",
		AuthenticationPath: "/identity", Declared: security.Authentication, Timeout: time.Second}, nil, security.Authentication)
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseIdleConnections()
	tr := a.client.Transport.(*http.Transport)
	if tr.Proxy != nil || tr.Protocols.HTTP2() || !tr.Protocols.HTTP1() || !tr.DisableCompression ||
		tr.TLSClientConfig.InsecureSkipVerify || tr.MaxResponseHeaderBytes != 8192 {
		t.Fatal("unexpected transport policy")
	}
}
