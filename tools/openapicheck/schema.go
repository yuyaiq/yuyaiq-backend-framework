package openapicheck

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	maxRefs                = 512
	maxExpandedSchemaNodes = 256
	maxTotalSchemaNodes    = 8192
)

type rejectLoader struct{}

func (rejectLoader) Load(string) (any, error) { return nil, ErrReference }

type compiler struct {
	doc                      map[string]any
	c                        *jsonschema.Compiler
	v30                      bool
	count, total, registered int
}

func newCompiler(doc map[string]any, v30 bool) *compiler {
	c := jsonschema.NewCompiler()
	c.UseLoader(rejectLoader{})
	c.AssertFormat()
	return &compiler{doc: doc, c: c, v30: v30}
}

func (c *compiler) compile(value any) (*jsonschema.Schema, error) {
	c.count = 0
	prepared, err := c.prepare(value, 0, map[string]bool{})
	if err != nil {
		return nil, err
	}
	c.registered++
	loc := fmt.Sprintf("https://openapicheck.invalid/schema/%d", c.registered)
	if c.c.AddResource(loc, prepared) != nil {
		return nil, ErrSchemaDefinition
	}
	s, err := c.c.Compile(loc)
	if err != nil {
		return nil, ErrSchemaDefinition
	}
	return s, nil
}

func componentRef(ref, kind string) bool {
	prefix := "#/components/" + kind + "/"
	return strings.HasPrefix(ref, prefix) && validComponent(ref[len(prefix):])
}

func validComponent(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, ch := range s {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("_.-", ch)) {
			return false
		}
	}
	return true
}

func get(m map[string]any, k string) map[string]any {
	x, _ := m[k].(map[string]any)
	return x
}

func (c *compiler) resolve(ref, kind string) (any, error) {
	if !componentRef(ref, kind) {
		return nil, ErrReference
	}
	name := ref[strings.LastIndexByte(ref, '/')+1:]
	obj, ok := get(get(c.doc, "components"), kind)[name]
	if !ok {
		return nil, ErrReference
	}
	return obj, nil
}

func (c *compiler) prepare(v any, depth int, stack map[string]bool) (any, error) {
	c.count++
	c.total++
	if c.count > maxExpandedSchemaNodes || c.total > maxTotalSchemaNodes || depth > 24 {
		return nil, ErrLimit
	}
	if b, ok := v.(bool); ok && !c.v30 {
		return b, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrSchemaDefinition
	}
	if val, ok := m["$ref"]; ok {
		ref, ok := val.(string)
		if !ok || len(m) != 1 {
			return nil, ErrProfile
		}
		if stack[ref] {
			return nil, ErrReference
		}
		target, err := c.resolve(ref, "schemas")
		if err != nil {
			return nil, err
		}
		stack[ref] = true
		result, err := c.prepare(target, depth+1, stack)
		delete(stack, ref)
		return result, err
	}
	out := make(map[string]any, len(m))
	for _, k := range sortedKeys(m) {
		x := m[k]
		switch k {
		case "type", "enum", "required", "minimum", "maximum", "multipleOf", "pattern", "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties", "const":
			if c.v30 && k == "const" {
				return nil, ErrProfile
			}
			if k == "pattern" {
				p, ok := x.(string)
				if !ok || len(p) > 256 {
					return nil, ErrProfile
				}
			}
			if k == "type" && c.v30 {
				if s, ok := x.(string); !ok || s == "null" {
					return nil, ErrProfile
				}
			}
			out[k] = x
		case "nullable":
			if _, ok := x.(bool); !c.v30 || !ok {
				return nil, ErrProfile
			}
		case "exclusiveMinimum", "exclusiveMaximum":
			if !c.v30 {
				out[k] = x
				break
			}
			ex, ok := x.(bool)
			if !ok {
				return nil, ErrProfile
			}
			if ex {
				if _, ok := m[strings.ToLower(k[len("exclusive"):])]; !ok {
					return nil, ErrSchemaDefinition
				}
			}
		case "properties":
			props, ok := x.(map[string]any)
			if !ok {
				return nil, ErrSchemaDefinition
			}
			p := make(map[string]any, len(props))
			for _, name := range sortedKeys(props) {
				y := props[name]
				n, err := c.prepare(y, depth+1, stack)
				if err != nil {
					return nil, err
				}
				p[name] = n
			}
			out[k] = p
		case "items", "additionalProperties", "not":
			if b, ok := x.(bool); ok && k == "additionalProperties" {
				out[k] = b
				break
			}
			n, err := c.prepare(x, depth+1, stack)
			if err != nil {
				return nil, err
			}
			out[k] = n
		case "allOf", "anyOf", "oneOf":
			members, ok := x.([]any)
			if !ok || len(members) < 1 || len(members) > 8 {
				return nil, ErrProfile
			}
			result := make([]any, len(members))
			for i, y := range members {
				n, err := c.prepare(y, depth+1, stack)
				if err != nil {
					return nil, err
				}
				result[i] = n
			}
			out[k] = result
		case "format":
			f, ok := x.(string)
			if !ok {
				return nil, ErrProfile
			}
			switch f {
			case "int32", "int64":
				if m["type"] != "integer" {
					return nil, ErrProfile
				}
			case "float", "double":
				// Floating storage width is descriptive in this verifier.
				if m["type"] != "number" {
					return nil, ErrProfile
				}
			case "date", "date-time", "uuid", "uri", "uri-reference", "email", "ipv4", "ipv6", "hostname", "json-pointer":
				out[k] = f
			default:
				return nil, ErrProfile
			}
		case "writeOnly":
			if b, ok := x.(bool); !ok || b {
				return nil, ErrProfile
			}
		case "title", "description", "default", "example", "examples", "readOnly", "deprecated", "externalDocs", "xml":
			// Annotations do not mutate the instance. The document is validated separately.
		default:
			if !strings.HasPrefix(k, "x-") {
				return nil, ErrProfile
			}
		}
	}
	if c.v30 {
		if m["nullable"] == true {
			if typ, ok := out["type"].(string); ok {
				out["type"] = []any{typ, "null"}
			}
		}
		for _, bound := range []string{"Minimum", "Maximum"} {
			if m["exclusive"+bound] == true {
				k := strings.ToLower(bound)
				out["exclusive"+bound] = out[k]
				delete(out, k)
			}
		}
	}
	if m["format"] == "int32" || m["format"] == "int64" {
		lower, upper := json.Number("-2147483648"), json.Number("2147483647")
		if m["format"] == "int64" {
			lower, upper = "-9223372036854775808", "9223372036854775807"
		}
		a, _ := out["allOf"].([]any)
		out["allOf"] = append(a, map[string]any{"minimum": lower, "maximum": upper})
	}
	return out, nil
}
