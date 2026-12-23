package problem_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	p "github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
)

func definitions() []p.Definition {
	return []p.Definition{
		{Code: "VALIDATION", Type: "urn:yuya:inventory:validation", Title: "Check submitted fields", Status: 422,
			Fields: []p.FieldRule{
				{Pointer: "/name", Code: "REQUIRED"},
				{Pointer: "/name", Code: "TOO_SHORT"},
				{Pointer: "/address/postcode", Code: "REQUIRED"},
				{Pointer: "/lines/*/unit~1net~0", Code: "OUT_OF_RANGE", IndexTokens: []int{1}},
				{Pointer: "/", Code: "REQUIRED"},
			},
			Extensions: []p.ExtensionRule{
				{Name: "retryable", Kind: p.BooleanExtension},
				{Name: "quota", Kind: p.IntegerExtension},
				{Name: "stage", Kind: p.EnumExtension, Values: []string{"binding", "validation"}},
			}},
		{Code: "CONFLICT", Type: "https://api.example.com/problems/product-conflict", Title: "Product conflict", Detail: "Public explanation.", Status: 409},
	}
}

func catalog(t *testing.T) *p.Catalog {
	t.Helper()
	got, err := p.NewCatalog(definitions())
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestCatalogDefinitions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func([]p.Definition) []p.Definition
	}{
		{"empty", func(_ []p.Definition) []p.Definition { return nil }},
		{"catalog-limit", func(_ []p.Definition) []p.Definition { return make([]p.Definition, p.MaxDefinitions+1) }},
		{"duplicate-code", func(d []p.Definition) []p.Definition { d[1].Code = d[0].Code; return d }},
		{"contradictory-type-status", func(d []p.Definition) []p.Definition { d[1].Type = d[0].Type; return d }},
		{"reserved-code", func(d []p.Definition) []p.Definition { d[0].Code = p.FallbackCode; return d }},
		{"dynamic-code-not-reflected", func(d []p.Definition) []p.Definition { d[0].Code = "synthetic password example"; return d }},
		{"title-required", func(d []p.Definition) []p.Definition { d[0].Title = ""; return d }},
		{"detail-controls", func(d []p.Definition) []p.Definition { d[0].Detail = "synthetic\ninternal"; return d }},
		{"duplicate-rule", func(d []p.Definition) []p.Definition { d[0].Fields = append(d[0].Fields, d[0].Fields[0]); return d }},
		{"wrong-index-token", func(d []p.Definition) []p.Definition { d[0].Fields[0].IndexTokens = []int{0}; return d }},
		{"duplicate-index-token", func(d []p.Definition) []p.Definition { d[0].Fields[3].IndexTokens = []int{1, 1}; return d }},
		{"invalid-index-position", func(d []p.Definition) []p.Definition { d[0].Fields[3].IndexTokens = []int{-1}; return d }},
		{"enum-size", func(d []p.Definition) []p.Definition { d[0].Extensions[2].Values = make([]string, 17); return d }},
		{"enum-duplicate", func(d []p.Definition) []p.Definition {
			d[0].Extensions[2].Values = []string{"value", "value"}
			return d
		}},
		{"enum-too-long", func(d []p.Definition) []p.Definition {
			d[0].Extensions[2].Values = []string{strings.Repeat("a", 65)}
			return d
		}},
		{"enum-format-control", func(d []p.Definition) []p.Definition { d[0].Extensions[2].Values = []string{"x\u202ey"}; return d }},
		{"duplicate-extension-case", func(d []p.Definition) []p.Definition { d[0].Extensions[1].Name = "Retryable"; return d }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := p.NewCatalog(tc.change(definitions()))
			if c != nil || !errors.Is(err, p.ErrInvalidCatalog) || strings.Contains(err.Error(), "synthetic") {
				t.Fatal("expected narrow catalog diagnostic")
			}
		})
	}
	for _, status := range []int{0, 200, 301, 399, 499, 599, 600} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			d := definitions()
			d[0].Status = status
			if _, err := p.NewCatalog(d); !errors.Is(err, p.ErrInvalidCatalog) {
				t.Fatalf("accepted status %d", status)
			}
		})
	}
	for i, typ := range []string{
		"about:blank", "urn:a:foo", "urn:urn:foo", "urn:ab:foo?", "urn:ab:x:", "urn:ab:bad%20data",
		"http://api.example.com/x", "https://user@api.example.com/x", "https://api.example.com:443/x",
		"https://api.example.com/x?", "https://api.example.com/x#y", "https://api.example.com",
		"https://127.0.0.1/x", "https://api.example..com/x", "https://api.example.com/../x", "https://api.example.com/x/",
		"https://API.example.com/x", "relative", "urn:ab:\n", "https://api.example.com/" + strings.Repeat("a", 260),
	} {
		t.Run(fmt.Sprintf("type-%02d", i), func(t *testing.T) {
			d := definitions()
			d[0].Type = typ
			if _, err := p.NewCatalog(d); !errors.Is(err, p.ErrInvalidCatalog) {
				t.Fatal("accepted type outside profile")
			}
		})
	}
	for _, reserved := range []string{"Type", "title", "status", "code", "detail", "instance", "CORRELATIONID", "errors"} {
		t.Run("reserved-"+reserved, func(t *testing.T) {
			d := definitions()
			d[0].Extensions[0].Name = reserved
			if _, err := p.NewCatalog(d); !errors.Is(err, p.ErrInvalidCatalog) {
				t.Fatal("allowed reserved extension")
			}
		})
	}
	for _, expected := range definitions() {
		t.Run(expected.Code, func(t *testing.T) {
			known, ok := catalog(t).Lookup(expected.Code)
			if !ok || known.Type != expected.Type || known.Title != expected.Title || known.Status != expected.Status {
				t.Fatal("required catalog identity absent")
			}
		})
	}
}

func TestCatalogCopiesAndReadsConcurrently(t *testing.T) {
	d := definitions()
	c, err := p.NewCatalog(d)
	if err != nil {
		t.Fatal(err)
	}
	d[0].Code = "CHANGED"
	d[0].Fields[3].IndexTokens[0] = 0
	d[0].Fields[3].Code = "CHANGED"
	d[0].Extensions[2].Values[0] = "changed"
	d[0].Extensions[2].Name = "changed"
	want := p.Occurrence{
		Fields:     []p.FieldError{{Pointer: "/lines/7/unit~1net~0", Code: "OUT_OF_RANGE"}},
		Extensions: []p.Extension{p.ExtEnum("stage", "binding")},
	}
	status, body, err := c.Marshal("VALIDATION", want)
	if err != nil || status != 422 {
		t.Fatal("input mutation changed a frozen catalog", err)
	}
	var group sync.WaitGroup
	for range 32 {
		group.Go(func() {
			for range 32 {
				gotStatus, got, err := c.Marshal("VALIDATION", want)
				if _, known := c.Lookup("VALIDATION"); err != nil || !known || gotStatus != status || !bytes.Equal(got, body) {
					t.Error("non-deterministic catalog read")
					return
				}
			}
		})
	}
	group.Wait()
}

func TestFieldPointer(t *testing.T) {
	ptr, err := p.Pointer("lines", "65535", "unit/net~")
	if ptr != "/lines/65535/unit~1net~0" || err != nil {
		t.Fatal(ptr, err)
	}
	for _, tc := range []struct{ pointer, code string }{
		{"/name", "REQUIRED"}, {"/address/postcode", "REQUIRED"}, {ptr, "OUT_OF_RANGE"}, {"/", "REQUIRED"}, {"/lines/0/unit~1net~0", "OUT_OF_RANGE"},
	} {
		t.Run(tc.pointer, func(t *testing.T) {
			_, _, err := catalog(t).Marshal("VALIDATION", p.Occurrence{Fields: []p.FieldError{{Pointer: tc.pointer, Code: tc.code}}})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, ptr := range []string{
		"", "/name~", "/name~2", "#/name", "/unknown", "/name\x00", "/name\u202e", "/name\u2028",
		"/lines/65536/unit~1net~0", "/lines/00/unit~1net~0", "/lines/*/unit~1net~0",
		"/lines/-/unit~1net~0", "/lines/+1/unit~1net~0", "/lines/١/unit~1net~0",
		"/lines/-1/unit~1net~0", "/" + strings.Repeat("a", 256), strings.Repeat("/a", 17), "/\xff",
	} {
		t.Run(fmt.Sprintf("invalid-%x", ptr), func(t *testing.T) {
			c := catalog(t)
			for _, code := range []string{"REQUIRED", "OUT_OF_RANGE"} {
				_, _, err := c.Marshal("VALIDATION", p.Occurrence{Fields: []p.FieldError{{Pointer: ptr, Code: code}}})
				if !errors.Is(err, p.ErrInvalidField) {
					t.Fatal("emitted undeclared or malformed pointer")
				}
			}
		})
	}
	for _, tokens := range [][]string{nil, {strings.Repeat("x", 256)}, {strings.Repeat("~", 128)}, {"x\r"}, {"\xff"}, make([]string, 17)} {
		if _, err := p.Pointer(tokens...); !errors.Is(err, p.ErrInvalidField) {
			t.Fatal("pointer constructor accepted invalid tokens")
		}
	}
	ok, err := p.Pointer(strings.Repeat("x", 255))
	if err != nil || len(ok) != 256 {
		t.Fatal("exact max rejected")
	}
	if ok, err := p.Pointer(""); err != nil || ok != "/" {
		t.Fatal("empty token allowed within nonempty pointer")
	}
}

func TestFieldOrderDedupAndLimits(t *testing.T) {
	c := catalog(t)
	a := p.FieldError{Pointer: "/name", Code: "REQUIRED"}
	b := p.FieldError{Pointer: "/address/postcode", Code: "REQUIRED"}
	z := p.FieldError{Pointer: "/name", Code: "TOO_SHORT"}
	fields := []p.FieldError{z, a, b, a}
	_, body, err := c.Marshal("VALIDATION", p.Occurrence{Fields: fields})
	if err != nil || fields[0] != z || !bytes.Contains(body, []byte(`"errors":[{"pointer":"/address/postcode","code":"REQUIRED"},{"pointer":"/name","code":"REQUIRED"},{"pointer":"/name","code":"TOO_SHORT"}]`)) {
		t.Fatal("order, dedup or ownership failure")
	}
	fields = make([]p.FieldError, p.MaxFieldErrors+1)
	for i := range fields {
		fields[i] = a
	}
	if _, _, err := c.Marshal("VALIDATION", p.Occurrence{Fields: fields[:p.MaxFieldErrors]}); err != nil {
		t.Fatal("exact occurrence limit rejected")
	}
	if _, _, err := c.Marshal("VALIDATION", p.Occurrence{Fields: fields}); !errors.Is(err, p.ErrInvalidField) {
		t.Fatal("unbounded fields")
	}
	d := definitions()
	d[0].Fields = []p.FieldRule{{Pointer: "/" + strings.Repeat("a", 251) + "/*", Code: strings.Repeat("A", 64), IndexTokens: []int{1}}}
	c, err = p.NewCatalog(d)
	if err != nil {
		t.Fatal(err)
	}
	fields = fields[:p.MaxFieldErrors]
	for i := range fields {
		fields[i] = p.FieldError{Pointer: "/" + strings.Repeat("a", 251) + fmt.Sprintf("/%d", i), Code: strings.Repeat("A", 64)}
	}
	if _, body, err := c.Marshal("VALIDATION", p.Occurrence{Fields: fields}); body != nil || !errors.Is(err, p.ErrDocumentLimit) {
		t.Fatal("oversize document accepted", err)
	}
	w := &trackedWriter{ResponseRecorder: httptest.NewRecorder()}
	if err := c.Write(w, "VALIDATION", p.Occurrence{Fields: fields}); !errors.Is(err, p.ErrDocumentLimit) || w.Code != 500 || w.headers != 1 || w.writes != 1 {
		t.Fatal("oversize document did not fail before writing normal status")
	}
}

type trackedWriter struct {
	*httptest.ResponseRecorder
	headers, writes int
	fail            bool
}

func (w *trackedWriter) WriteHeader(status int) { w.headers++; w.ResponseRecorder.WriteHeader(status) }
func (w *trackedWriter) Write(b []byte) (int, error) {
	w.writes++
	if w.fail {
		return 1, errors.New("transport path points to synthetic secret")
	}
	return w.ResponseRecorder.Write(b)
}

func TestExtensionsAndFallback(t *testing.T) {
	c := catalog(t)
	w := &trackedWriter{ResponseRecorder: httptest.NewRecorder()}
	w.Header().Set("Content-Length", "1")
	err := c.Write(w, "VALIDATION", p.Occurrence{
		CorrelationID: "req-1.A_b",
		Extensions:    []p.Extension{p.ExtEnum("stage", "binding"), p.ExtInt("quota", p.MaxSafeInteger), p.ExtBool("retryable", false)},
	})
	if err != nil || w.headers != 1 || w.writes != 1 || w.Code != 422 || w.Header().Get("Content-Length") != "" ||
		w.Header().Get("Content-Type") != "application/problem+json" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(w.Body.String(), `"retryable":false`) || !strings.Contains(w.Body.String(), `"quota":9007199254740991`) {
		t.Fatal("wrong successful response", err)
	}
	for _, tc := range []struct {
		name, code string
		o          p.Occurrence
		want       error
		keepID     bool
	}{
		{"unknown-cause", "SELECT synthetic_password FROM internal", p.Occurrence{CorrelationID: "req-ok"}, p.ErrUnknownCode, true},
		{"untrusted-enum", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtEnum("stage", "synthetic_password")}}, p.ErrInvalidExtension, false},
		{"invalid-correlation", "CONFLICT", p.Occurrence{CorrelationID: "synthetic_password\r\n"}, p.ErrInvalidCorrelation, false},
		{"long-id", "CONFLICT", p.Occurrence{CorrelationID: strings.Repeat("a", 65)}, p.ErrInvalidCorrelation, false},
		{"untrusted-pointer", "VALIDATION", p.Occurrence{Fields: []p.FieldError{{Pointer: "/synthetic_password", Code: "REQUIRED"}}}, p.ErrInvalidField, false},
		{"untrusted-field-code", "VALIDATION", p.Occurrence{Fields: []p.FieldError{{Pointer: "/name", Code: "SYNTHETIC_PASSWORD"}}}, p.ErrInvalidField, false},
		{"wrong-kind", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtInt("stage", 1)}}, p.ErrInvalidExtension, false},
		{"unknown-member", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtBool("internal", true)}}, p.ErrInvalidExtension, false},
		{"reserved-member", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtBool("status", true)}}, p.ErrInvalidExtension, false},
		{"duplicate-member", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtBool("retryable", true), p.ExtBool("retryable", false)}}, p.ErrInvalidExtension, false},
		{"wide-integer", "VALIDATION", p.Occurrence{Extensions: []p.Extension{p.ExtInt("quota", -p.MaxSafeInteger-1)}}, p.ErrInvalidExtension, false},
		{"too-many-extensions", "VALIDATION", p.Occurrence{Extensions: make([]p.Extension, p.MaxExtensions+1)}, p.ErrInvalidExtension, false},
		{"zero-extension", "VALIDATION", p.Occurrence{Extensions: []p.Extension{{}}}, p.ErrInvalidExtension, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &trackedWriter{ResponseRecorder: httptest.NewRecorder()}
			got := c.Write(w, tc.code, tc.o)
			if !errors.Is(got, tc.want) || w.headers != 1 || w.writes != 1 || w.Code != 500 ||
				strings.Contains(strings.ToLower(w.Body.String()+fmt.Sprint(got)), "synthetic") ||
				strings.Contains(w.Body.String(), "SELECT") {
				t.Fatal("unsafe fallback")
			}
			var b map[string]any
			wantLen := 4
			if tc.keepID {
				wantLen++
			}
			if json.Unmarshal(w.Body.Bytes(), &b) != nil || len(b) != wantLen || b["type"] != "about:blank" ||
				b["code"] != p.FallbackCode || b["status"] != float64(500) || b["title"] != http.StatusText(500) ||
				(tc.keepID && b["correlationId"] != "req-ok") {
				t.Fatal("incorrect fallback shape")
			}
		})
	}
	t.Run("transport-failure-is-not-retried", func(t *testing.T) {
		w := &trackedWriter{ResponseRecorder: httptest.NewRecorder(), fail: true}
		err := c.Write(w, "CONFLICT", p.Occurrence{})
		if !errors.Is(err, p.ErrTransport) || w.writes != 1 || strings.Contains(err.Error(), "synthetic") {
			t.Fatal("transport error leaked or was retried")
		}
	})
	t.Run("zero-value-and-id-boundary", func(t *testing.T) {
		var empty p.Catalog
		w := httptest.NewRecorder()
		if !errors.Is(empty.Write(w, "VALIDATION", p.Occurrence{}), p.ErrUnknownCode) || w.Code != 500 {
			t.Fatal("unsafe empty catalog")
		}
		if !p.ValidCorrelationID(strings.Repeat("A", 64)) || p.ValidCorrelationID("") || p.ValidCorrelationID("á") {
			t.Fatal("invalid ID handling")
		}
	})
}
