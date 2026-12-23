package openapi

import (
	"encoding/json"

	"github.com/yuyaiq/yuyaiq-backend-framework/core/problem"
)

const ProblemMediaType = "application/problem+json"

// ProblemDetails describes the public wire shape owned by core/problem.
// With a governed Definition, NewCatalog validates it first and the same
// definition can drive the runtime catalog and its schema. Extensions remain
// optional at the occurrence level. Neither helper writes an HTTP response.
func ProblemDetails(def *problem.Definition) (*Schema, error) {
	properties := map[string]*Schema{
		"type": {Type: "string", Format: "uri"}, "title": {Type: "string"}, "status": {Type: "integer"},
		"code": {Type: "string"}, "detail": {Type: "string"}, "correlationId": {Type: "string"},
	}
	closed := false
	s := &Schema{Type: "object", Required: []string{"type", "title", "status", "code"}, Properties: properties, AdditionalProperties: &closed}
	if def == nil {
		return s, nil
	}
	if _, err := problem.NewCatalog([]problem.Definition{*def}); err != nil {
		return nil, ErrSchema
	}
	encoded := func(x any) []json.RawMessage { b, _ := json.Marshal(x); return []json.RawMessage{b} }
	properties["type"].Enum = encoded(def.Type)
	properties["code"].Enum = encoded(def.Code)
	properties["status"].Enum = encoded(def.Status)
	if len(def.Fields) > 0 {
		properties["errors"] = &Schema{Type: "array", Items: &Schema{Type: "object", Required: []string{"pointer", "code"}, AdditionalProperties: &closed, Properties: map[string]*Schema{"pointer": {Type: "string"}, "code": {Type: "string"}}}}
	}
	for _, rule := range def.Extensions {
		switch rule.Kind {
		case problem.BooleanExtension:
			properties[rule.Name] = &Schema{Type: "boolean"}
		case problem.IntegerExtension:
			n := float64(problem.MaxSafeInteger)
			low := -n
			properties[rule.Name] = &Schema{Type: "integer", Minimum: &low, Maximum: &n}
		case problem.EnumExtension:
			p := &Schema{Type: "string"}
			for _, x := range rule.Values {
				p.Enum = append(p.Enum, encoded(x)...)
			}
			properties[rule.Name] = p
		}
	}
	return s, nil
}
