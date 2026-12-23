package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
)

func fixture() (Contract, []Route) {
	p, _ := ProblemDetails(nil)
	path := "/v1/echo/{id}"
	props := map[string]*Schema{
		"id":       {Type: "string", Pattern: "^[a-z]+$"},
		"labels":   {Type: "array", Items: &Schema{Type: "string"}},
		"attempt":  {Type: "integer", Format: "int32"},
		"rate":     {Type: "number", Format: "double"},
		"approved": {Type: "boolean", Default: json.RawMessage("false")},
	}
	s := &Schema{Type: "object", Properties: props, Required: []string{"id"}}
	c := Contract{Info: Info{Title: "Synthetic samples", Version: "1.0.0"}, Components: Components{
		Schemas:   map[string]*Schema{"Payload": s, "Problem": p},
		Responses: map[string]Response{"Rejected": {Description: "Rejected", Content: map[string]Media{ProblemMediaType: {Schema: &Schema{Ref: "#/components/schemas/Problem"}}}}},
		Bearer:    map[string]BearerMode{"bearer": JWT},
	}, Operations: []Operation{{
		Method: "POST", Path: path, ID: "echo.create", Summary: "Submit an echo", Description: "Synthetic input only", Tags: []string{"echo"}, Deprecated: true,
		Bearer: []string{"bearer"},
		Parameters: []Parameter{
			{Name: "id", In: "path", Required: true, Schema: &Schema{Type: "string"}},
			{Name: "mode", In: "query", Schema: &Schema{Type: "string", Enum: []json.RawMessage{[]byte(`"fast"`), []byte(`"standard"`)}, Default: []byte(`"fast"`)}},
			{Name: "X-Correlation-ID", In: "header", Schema: &Schema{Type: "string"}},
		},
		RequestBody: &RequestBody{Required: true, Content: map[string]Media{"application/json": {Schema: &Schema{Ref: "#/components/schemas/Payload"}}}},
		Responses:   map[int]Response{200: {Description: "OK", Content: map[string]Media{"application/json": {Schema: &Schema{Ref: "#/components/schemas/Payload"}}}}, 400: {Ref: "#/components/responses/Rejected"}},
	}}}
	return c, []Route{{"POST", path, true}, {http.MethodGet, "/healthz", false}}
}

func TestContractCanonicalPublicShape(t *testing.T) {
	c, rs := fixture()
	one, err := c.JSON(rs)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		_, again := fixture()
		c.Components.Schemas = map[string]*Schema{"Problem": c.Components.Schemas["Problem"], "Payload": c.Components.Schemas["Payload"]}
		b, e := c.JSON(again)
		if e != nil || !bytes.Equal(one, b) {
			t.Fatal("nondeterministic contract")
		}
	}
	for _, want := range []string{`"openapi":"3.1.2"`, `"title":"Synthetic samples"`, `"operationId":"echo.create"`, `"deprecated":true`, `"in":"query"`, `"in":"header"`, `"requestBody"`, `"bearerFormat":"JWT"`, `"security":[{"bearer":[]}]`, `"application/problem+json"`, `"required":["id"]`, `"type":"array"`} {
		if !bytes.Contains(one, []byte(want)) {
			t.Errorf("public contract missing %s", want)
		}
	}
	if bytes.Contains(one, []byte("/healthz")) {
		t.Fatal("internal route published")
	}
	c.Components.Bearer["bearer"] = Opaque
	two, e := c.JSON(rs)
	if e != nil || bytes.Contains(two, []byte("bearerFormat")) || !bytes.Contains(two, []byte("not the caller")) {
		t.Fatal("opaque mode documented incorrectly")
	}
}

func TestRejectsInvalidContracts(t *testing.T) {
	cases := []struct {
		name   string
		want   error
		change func(*Contract, *[]Route)
	}{
		{"metadata", ErrMetadata, func(c *Contract, _ *[]Route) { c.Info.Title = "bad\ntext" }},
		{"info_missing", ErrMetadata, func(c *Contract, _ *[]Route) { c.Info.Version = "" }},
		{"operation_id", ErrMetadata, func(c *Contract, _ *[]Route) { c.Operations[0].ID = " bad" }},
		{"duplicate_operation", ErrDuplicate, func(c *Contract, _ *[]Route) {
			x := c.Operations[0]
			x.ID = "echo.other"
			c.Operations = append(c.Operations, x)
		}},
		{"duplicate_id", ErrDuplicate, func(c *Contract, _ *[]Route) {
			x := c.Operations[0]
			x.Path = "/other"
			c.Operations = append(c.Operations, x)
		}},
		{"bad_method", ErrRoute, func(c *Contract, r *[]Route) { c.Operations[0].Method = "post"; (*r)[0].Method = "post" }},
		{"bad_path", ErrRoute, func(c *Contract, r *[]Route) { c.Operations[0].Path = "/a%2Fb"; (*r)[0].Path = "/a%2Fb" }},
		{"different_method", ErrRoute, func(c *Contract, r *[]Route) { (*r)[0].Method = "PATCH" }},
		{"unregistered_operation", ErrRoute, func(c *Contract, r *[]Route) { (*r)[0].Public = false }},
		{"undocumented_public_route", ErrRoute, func(c *Contract, r *[]Route) { (*r)[1].Public = true }},
		{"duplicate_registered", ErrDuplicate, func(c *Contract, r *[]Route) { *r = append(*r, (*r)[0]) }},
		{"missing_path_parameter", ErrParameter, func(c *Contract, _ *[]Route) { c.Operations[0].Parameters = c.Operations[0].Parameters[1:] }},
		{"optional_path_parameter", ErrParameter, func(c *Contract, _ *[]Route) { c.Operations[0].Parameters[0].Required = false }},
		{"protected_header", ErrParameter, func(c *Contract, _ *[]Route) { c.Operations[0].Parameters[2].Name = "AUTHORIZATION" }},
		{"duplicate_header", ErrDuplicate, func(c *Contract, _ *[]Route) {
			p := c.Operations[0].Parameters[2]
			p.Name = "x-correlation-id"
			c.Operations[0].Parameters = append(c.Operations[0].Parameters, p)
		}},
		{"request_missing_media", ErrResponse, func(c *Contract, _ *[]Route) { c.Operations[0].RequestBody = &RequestBody{} }},
		{"unknown_media", ErrResponse, func(c *Contract, _ *[]Route) { c.Operations[0].RequestBody.Content["text/*"] = Media{} }},
		{"status_out_of_range", ErrResponse, func(c *Contract, _ *[]Route) { c.Operations[0].Responses[777] = Response{Description: "Invalid"} }},
		{"bodyless_status", ErrResponse, func(c *Contract, _ *[]Route) { c.Operations[0].Responses[204] = c.Operations[0].Responses[200] }},
		{"response_without_description", ErrResponse, func(c *Contract, _ *[]Route) { c.Operations[0].Responses[200] = Response{} }},
		{"external_ref", ErrReference, func(c *Contract, _ *[]Route) {
			c.Components.Schemas["Payload"] = &Schema{Ref: "https://example.invalid/schema"}
		}},
		{"missing_ref", ErrReference, func(c *Contract, _ *[]Route) { delete(c.Components.Schemas, "Payload") }},
		{"recursive_ref", ErrReference, func(c *Contract, _ *[]Route) {
			c.Components.Schemas["Payload"] = &Schema{Ref: "#/components/schemas/Payload"}
		}},
		{"invalid_response_ref", ErrReference, func(c *Contract, _ *[]Route) {
			c.Operations[0].Responses[400] = Response{Ref: "#/components/responses/Missing"}
		}},
		{"ref_with_sibling", ErrReference, func(c *Contract, _ *[]Route) {
			c.Components.Schemas["Payload"] = &Schema{Ref: "#/components/schemas/Problem", Type: "object"}
		}},
		{"invalid_required", ErrSchema, func(c *Contract, _ *[]Route) { c.Components.Schemas["Payload"].Required = []string{"not_present"} }},
		{"incompatible_type", ErrSchema, func(c *Contract, _ *[]Route) { c.Components.Schemas["Payload"].Type = "null" }},
		{"unsupported_format", ErrSchema, func(c *Contract, _ *[]Route) { c.Components.Schemas["Payload"].Properties["id"].Format = "custom" }},
		{"enum_invalid_default", ErrSchema, func(c *Contract, _ *[]Route) { c.Operations[0].Parameters[1].Schema.Default = []byte(`"bad"`) }},
		{"missing_security", ErrSecurity, func(c *Contract, _ *[]Route) { c.Operations[0].Bearer = []string{"unconfigured"} }},
		{"unsupported_security", ErrSecurity, func(c *Contract, _ *[]Route) { c.Components.Bearer["bearer"] = "oauth2" }},
		{"limits", ErrLimit, func(c *Contract, _ *[]Route) { c.Operations = make([]Operation, MaxOperations+1) }},
	}
	for _, s := range cases {
		t.Run(s.name, func(t *testing.T) {
			c, rs := fixture()
			s.change(&c, &rs)
			b, err := c.JSON(rs)
			if b != nil || !errors.Is(err, s.want) {
				t.Fatalf("expected %v; got %v", s.want, err)
			}
			if strings.Contains(err.Error(), "example.invalid") {
				t.Fatal("input echoed")
			}
		})
	}
}

func TestProblemSchemaConsumesGovernedRules(t *testing.T) {
	def := problem.Definition{Status: 400, Code: "BAD_INPUT", Type: "urn:ybf:problem:bad-input", Title: "Bad input", Fields: []problem.FieldRule{{Pointer: "/name", Code: "REQUIRED"}},
		Extensions: []problem.ExtensionRule{{Name: "tryAgain", Kind: problem.BooleanExtension}, {Name: "retryCount", Kind: problem.IntegerExtension}, {Name: "category", Kind: problem.EnumExtension, Values: []string{"syntax", "business"}}},
	}
	s, err := ProblemDetails(&def)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := problem.NewCatalog([]problem.Definition{def})
	if err != nil {
		t.Fatal(err)
	}
	_, body, err := cat.Marshal(def.Code, problem.Occurrence{Fields: []problem.FieldError{{Pointer: "/name", Code: "REQUIRED"}}, Extensions: []problem.Extension{problem.ExtBool("tryAgain", false), problem.ExtInt("retryCount", 2), problem.ExtEnum("category", "business")}})
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		t.Fatal("runtime body invalid")
	}
	for k := range obj {
		if s.Properties[k] == nil {
			t.Fatalf("runtime emits undocumented field %s", k)
		}
	}
	def.Extensions[0].Name = "status"
	if _, err := ProblemDetails(&def); !errors.Is(err, ErrSchema) {
		t.Fatal("documented ungoverned extension")
	}
}

func BenchmarkCompile(b *testing.B) {
	for _, size := range []int{2, 20, 100} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			c, _ := fixture()
			t := c.Operations[0]
			c.Operations = nil
			rs := make([]Route, 0, size)
			for i := range size {
				x := t
				x.Path = fmt.Sprintf("/v1/route%d/{id}", i)
				x.ID = fmt.Sprintf("route%d", i)
				c.Operations = append(c.Operations, x)
				rs = append(rs, Route{x.Method, x.Path, true})
			}
			d, e := c.JSON(rs)
			if e != nil {
				b.Fatal(e)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(d)))
			for b.Loop() {
				if _, e := c.JSON(rs); e != nil {
					b.Fatal(e)
				}
			}
			b.ReportMetric(float64(len(d)), "document-B")
		})
	}
}

func TestDecimalConstraintsUseWireValue(t *testing.T) {
	c, rs := fixture()
	min := 0.1
	c.Components.Schemas["Payload"].Properties["rate"] = &Schema{Type: "number", Minimum: &min, Maximum: &min, Enum: []json.RawMessage{[]byte("0.10")}}
	if _, err := c.JSON(rs); err != nil {
		t.Fatal(err)
	}
	c.Components.Schemas["Payload"].Properties["rate"].Enum = []json.RawMessage{[]byte("0.0999999999999999999")}
	if _, err := c.JSON(rs); !errors.Is(err, ErrSchema) {
		t.Fatal("declaration below the wire bound accepted")
	}
}
