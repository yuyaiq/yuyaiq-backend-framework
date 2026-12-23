package securityhttp

import (
	"context"
	"net/http"
	"strings"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/security"
)

const maxBearerBytes = 4096

// Bearer creates a strict RFC 6750 wire preparer. The trusted composition
// supplies an attachment function, e.g. httpsecurity.WithBearerEvidence.
// Parsing validates syntax only; the Boundary still verifies credentials.
func Bearer(attach func(context.Context, string) (context.Context, error)) Evidence {
	if attach == nil {
		return Evidence{Challenge: "Bearer"}
	}
	return Evidence{Challenge: "Bearer", Prepare: func(r *http.Request) (context.Context, error) {
		var raw string
		found := false
		for k, values := range r.Header {
			if !strings.EqualFold(k, "Authorization") {
				continue
			}
			if found || len(values) != 1 {
				return nil, security.ErrUnauthenticated
			}
			found, raw = true, values[0]
		}
		// Bound parsing work; accept a case-insensitive scheme and one or
		// more ASCII SP as defined by RFC 6750, not tabs or folded values.
		if !found || len(raw) > maxBearerBytes+16 || len(raw) < 8 ||
			!strings.EqualFold(raw[:6], "Bearer") || raw[6] != ' ' {
			return nil, security.ErrUnauthenticated
		}
		token := strings.TrimLeft(raw[7:], " ")
		content := strings.TrimRight(token, "=")
		if len(token) > maxBearerBytes || len(content) == 0 {
			return nil, security.ErrUnauthenticated
		}
		for i := range len(content) {
			c := content[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~+/", rune(c))) {
				return nil, security.ErrUnauthenticated
			}
		}
		return attach(r.Context(), token)
	}}
}
