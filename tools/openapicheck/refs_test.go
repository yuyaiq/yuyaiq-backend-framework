package openapicheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const literalValue = `{"$ref":"https://example.invalid/instance-data","$schema":"business-metadata"}`

func referenceFixture(version, schema, media, extra string) string {
	return fmt.Sprintf(`{"openapi":%q,"info":{"title":"references","version":"1"},"paths":{"/record":{"get":{"responses":{"200":{"description":"ok","content":{"application/json":{"schema":%s%s}}}}}}}%s}`, version, schema, media, extra)
}

func TestLiteralReferenceREDGREEN(t *testing.T) {
	for _, version := range []string{"3.0.3", "3.1.2"} {
		t.Run(version, func(t *testing.T) {
			cases := map[string][2]string{
				"inline-example": {`{"type":"object"}`, `,"example":` + literalValue},
				"enum-object":    {`{"type":"object","enum":[` + literalValue + `]}`, ""},
			}
			for _, name := range []string{"$ref", "$schema", "$id", "$anchor", "$dynamicRef", "$dynamicAnchor", "$recursiveRef", "$recursiveAnchor", "$vocabulary", "jsonSchemaDialect"} {
				schema, err := json.Marshal(map[string]any{"type": "object", "properties": map[string]any{name: map[string]string{"type": "string"}}})
				if err != nil {
					t.Fatal(err)
				}
				cases[name] = [2]string{string(schema), ""}
			}
			for _, name := range sortedKeys(cases) {
				t.Run(name, func(t *testing.T) {
					f := cases[name]
					if _, err := Load(context.Background(), strings.NewReader(referenceFixture(version, f[0], f[1], ""))); err != nil {
						t.Fatalf("valid literal name or value was rejected: %v", err)
					}
				})
			}
		})
	}
}

func TestReferenceDataPositions(t *testing.T) {
	for _, tc := range []struct{ name, version, schema, media, extra string }{
		{"default", "3.0.3", `{"type":"object","default":` + literalValue + `}`, "", ""},
		{"const", "3.1.2", `{"type":"object","const":` + literalValue + `}`, "", ""},
		{"schema-examples", "3.1.2", `{"type":"object","examples":[` + literalValue + `]}`, "", ""},
		{"extensions", "3.0.3", `{"type":"object","x-fixture":` + literalValue + `}`, "", `,"x-note":` + literalValue},
		{"named-example", "3.1.2", `{"type":"object"}`, `,"examples":{"one":{"value":` + literalValue + `}}`, ""},
		{"example-component", "3.0.3", `{"type":"object"}`, `,"examples":{"one":{"$ref":"#/components/examples/jsonSchemaDialect"}}`, `,"components":{"examples":{"jsonSchemaDialect":{"value":` + literalValue + `}}}`},
		{"local-under-literal-name", "3.1.2", `{"type":"object","properties":{"$ref":{"$ref":"#/components/schemas/jsonSchemaDialect"}}}`, "", `,"components":{"schemas":{"jsonSchemaDialect":{"type":"string"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) { loadTest(t, referenceFixture(tc.version, tc.schema, tc.media, tc.extra)) })
	}
	t.Run("nested-documentation-extension", func(t *testing.T) {
		doc := referenceFixture("3.1.2", `{"type":"object"}`, "", "")
		doc = strings.Replace(doc, `"title":"references"`, `"title":"references","contact":{"x-literal":`+literalValue+`}`, 1)
		loadTest(t, doc)
	})
	t.Run("yaml", func(t *testing.T) {
		doc := strings.Replace(yamlDoc, `type: integer
                nullable: true
                minimum: 1
                exclusiveMinimum: true
                maximum: 9007199254740993
                default: 3`, `type: object
                properties:
                  $ref: {type: string}
                  $schema: {type: string}
                example:
                  $ref: 'https://example.invalid/data'
                  $schema: 'literal'`, 1)
		if doc == yamlDoc {
			t.Fatal("fixture not updated")
		}
		loadTest(t, doc)
	})
}

func TestRealReferencesStillChecked(t *testing.T) {
	const external = `{"$ref":"https://example.invalid/fixture"}`
	const scalar = `{"type":"string"}`
	for _, version := range []string{"3.0.3", "3.1.2"} {
		t.Run(version, func(t *testing.T) {
			base := referenceFixture(version, scalar, "", "")
			cases := map[string]string{
				"response-schema":             referenceFixture(version, external, "", ""),
				"literal-property-schema":     referenceFixture(version, `{"properties":{"$ref":`+external+`}}`, "", ""),
				"header":                      strings.Replace(base, `"description":"ok"`, `"description":"ok","headers":{"X-Foo":`+external+`}`, 1),
				"response-ref":                strings.Replace(base, `{"description":"ok","content":{"application/json":{"schema":{"type":"string"}}}}`, external, 1),
				"example-ref":                 referenceFixture(version, scalar, `,"examples":{"one":`+external+`}`, ""),
				"extension-named-example-ref": referenceFixture(version, scalar, `,"examples":{"x-one":`+external+`}`, ""),
				"request-schema":              strings.Replace(base, `"get":{"responses"`, `"post":{"requestBody":{"content":{"application/json":{"schema":`+external+`}}},"responses"`, 1),
				"component":                   referenceFixture(version, scalar, "", `,"components":{"schemas":{"x-Named":`+external+`}}`),
				"composition":                 referenceFixture(version, `{"allOf":[`+external+`]}`, "", ""),
				"file":                        referenceFixture(version, `{"$ref":"file:///nonexistent-manifest-fixture.json"}`, "", ""),
				"escape":                      referenceFixture(version, `{"$ref":"#/components/schemas/../elsewhere"}`, "", ""),
			}
			for _, name := range sortedKeys(cases) {
				t.Run(name, func(t *testing.T) {
					if cases[name] == base {
						t.Fatal("fixture not updated")
					}
					_, err := Load(context.Background(), strings.NewReader(cases[name]))
					if !errors.Is(err, ErrReference) || err.Error() != ErrReference.Error() {
						t.Fatalf("unsanitized or unexpected diagnostic: %v", err)
					}
				})
			}
		})
	}
}

func TestReferenceBudgetsExcludeLiteralData(t *testing.T) {
	// Each unused component adds exactly one real reference, without
	// exercising the separate expansion budget for response compilation.
	literal := strings.TrimSuffix(strings.Repeat(literalValue+",", maxRefs+1), ",")
	props := make([]string, 0, maxRefs+1)
	for i := 0; i <= maxRefs; i++ {
		props = append(props, fmt.Sprintf(`"R%d":{"$ref":"#/components/schemas/Text"}`, i))
	}
	makeDoc := func(n int) string {
		return referenceFixture("3.1.2", `{"type":"object"}`, `,"example":{"data":[`+literal+`]}`, `,"components":{"schemas":{"Text":{"type":"string"},`+strings.Join(props[:n], ",")+`}}`)
	}
	loadTest(t, makeDoc(maxRefs))
	if _, err := Load(context.Background(), strings.NewReader(makeDoc(maxRefs+1))); !errors.Is(err, ErrLimit) {
		t.Fatalf("expected unchanged reference limit, got %v", err)
	}
}

func TestLiteralReferenceOverHTTP(t *testing.T) {
	const schema = `{"type":"object","required":["$ref","$schema"],"properties":{"$ref":{"$ref":"#/components/schemas/Text"},"$schema":{"type":"string"}}}`
	c := loadTest(t, referenceFixture("3.1.2", schema, "", `,"components":{"schemas":{"Text":{"type":"string"}}}`))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, literalValue)
	}))
	t.Cleanup(s.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+"/record", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := c.CheckResponse(req, response)
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Body.Close()
	got, err := io.ReadAll(verified.Body)
	if err != nil || string(got) != literalValue {
		t.Fatalf("body not preserved: %v", err)
	}
}

func TestNoReferenceRetrieval(t *testing.T) {
	var requests atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(s.Close)
	raw, _ := json.Marshal(map[string]string{"$ref": s.URL + "/fixture"})
	loadTest(t, referenceFixture("3.1.2", `{"type":"object"}`, `,"examples":{"one":{"value":`+string(raw)+`}}`, ""))
	for _, media := range []string{"", `,"examples":{"one":` + string(raw) + `}`} {
		schema := string(raw)
		if media != "" {
			schema = `{"type":"object"}`
		}
		_, err := Load(t.Context(), strings.NewReader(referenceFixture("3.1.2", schema, media, "")))
		if !errors.Is(err, ErrReference) {
			t.Fatalf("external reference not rejected: %v", err)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("unexpected HTTP retrievals: %d", n)
	}
}

func TestSchemaExpansionLimitStillEnforced(t *testing.T) {
	fields := make([]string, 40)
	for i := range fields {
		fields[i] = fmt.Sprintf(`"P%d":{"type":"string"}`, i)
	}
	refs := strings.TrimSuffix(strings.Repeat(`{"$ref":"#/components/schemas/Wide"},`, 8), ",")
	doc := referenceFixture("3.1.2", `{"allOf":[`+refs+`]}`, "", `,"components":{"schemas":{"Wide":{"type":"object","properties":{`+strings.Join(fields, ",")+`}}}}`)
	_, err := Load(t.Context(), strings.NewReader(doc))
	if !errors.Is(err, ErrLimit) {
		t.Fatalf("expected schema expansion limit, got %v", err)
	}
}
