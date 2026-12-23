package problemtest_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	p "github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem/problemtest"
)

func TestCheckExactWireContract(t *testing.T) {
	c, err := p.NewCatalog([]p.Definition{{
		Code: "BAD_FIELD", Type: "urn:local:bad-field", Title: "Check field", Status: 422,
		Fields:     []p.FieldRule{{Pointer: "/item/name", Code: "REQUIRED"}},
		Extensions: []p.ExtensionRule{{Name: "retryable", Kind: p.BooleanExtension}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := p.Occurrence{CorrelationID: "req-1", Fields: []p.FieldError{{Pointer: "/item/name", Code: "REQUIRED"}}, Extensions: []p.Extension{p.ExtBool("retryable", false)}}
	const wire = `{"status":422,"type":"urn:local:bad-field","title":"Check field","code":"BAD_FIELD","correlationId":"req-1","errors":[{"pointer":"/item/name","code":"REQUIRED"}],"retryable":false}`
	for _, tc := range []struct {
		name string
		edit func(*http.Response)
	}{
		{"valid-different-member-order", nil},
		{"wrong-http-status", func(r *http.Response) { r.StatusCode = 400 }},
		{"wrong-media", func(r *http.Response) { r.Header.Set("Content-Type", "application/json") }},
		{"duplicate-media", func(r *http.Response) { r.Header.Add("Content-Type", "application/problem+json") }},
		{"missing-nosniff", func(r *http.Response) { r.Header.Del("X-Content-Type-Options") }},
		{"body-status-mismatch", replace(wire, "422", "409")},
		{"malformed-json", replace(wire, "422", "INVALID")},
		{"wrong-status-type", replace(wire, "422", `"422"`)},
		{"missing-title", replace(wire, `"title":"Check field",`, "")},
		{"missing-type", replace(wire, `"type":"urn:local:bad-field",`, "")},
		{"incorrect-code", replace(wire, "BAD_FIELD", "PRIVATE_CAUSE")},
		{"wrong-correlator", replace(wire, "req-1", "req-2")},
		{"invalid-pointer", replace(wire, "/item/name", "/item/~3")},
		{"duplicate-top-member", replace(wire, `"status":422`, `"status":409,"status":422`)},
		{"duplicate-nested-member", replace(wire, `"code":"REQUIRED"`, `"code":"REQUIRED","code":"REQUIRED"`)},
		{"extension-type", replace(wire, "false", `"false"`)},
		{"extension-depth", replace(wire, "false", `{"nested":false}`)},
		{"extension-undeclared", replace(wire, "retryable", "sensitive")},
		{"oversized-body", replace(wire, "422", "422"+strings.Repeat(" ", p.MaxDocumentBytes))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Response{StatusCode: 422, Body: io.NopCloser(strings.NewReader(wire)), Header: http.Header{
				"Content-Type": {"application/problem+json"}, "X-Content-Type-Options": {"nosniff"},
			}}
			defer r.Body.Close()
			if tc.edit != nil {
				tc.edit(r)
			}
			err := problemtest.Check(r, c, "BAD_FIELD", want)
			if (tc.edit == nil) != (err == nil) || strings.Contains(str(err), "PRIVATE_CAUSE") {
				t.Fatal("unexpected contract verdict", err)
			}
		})
	}
	t.Run("unknown-expected-code", func(t *testing.T) {
		w := httptest.NewRecorder()
		_ = c.Write(w, "UNKNOWN", p.Occurrence{CorrelationID: "req-1"})
		if err := problemtest.Check(w.Result(), c, "UNKNOWN", p.Occurrence{}); err != p.ErrUnknownCode {
			t.Fatal("expected unknown code diagnosis", err)
		}
		if err := problemtest.CheckFallback(w.Result(), "req-1"); err != nil {
			t.Fatal(err)
		}
	})
}

func replace(wire, old, new string) func(*http.Response) {
	return func(r *http.Response) {
		r.Body = io.NopCloser(strings.NewReader(strings.Replace(wire, old, new, 1)))
	}
}

func str(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
