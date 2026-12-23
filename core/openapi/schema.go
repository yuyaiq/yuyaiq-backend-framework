package openapi

import (
	"encoding/json"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Schema is the supported JSON Schema 2020-12 subset. Ref, if nonempty,
// must be the entire schema and name a registered same-document component.
// Examples and defaults are optional reviewed public JSON scalars.
type Schema struct {
	Ref                  string             `json:"$ref,omitempty"`
	Type                 string             `json:"type,omitempty"`
	Format               string             `json:"format,omitempty"`
	Properties           map[string]*Schema `json:"properties,omitempty"`
	Required             []string           `json:"required,omitempty"`
	AdditionalProperties *bool              `json:"additionalProperties,omitempty"`
	Items                *Schema            `json:"items,omitempty"`
	Enum                 []json.RawMessage  `json:"enum,omitempty"`
	Default              json.RawMessage    `json:"default,omitempty"`
	Examples             []json.RawMessage  `json:"examples,omitempty"`
	Pattern              string             `json:"pattern,omitempty"`
	MinLength            *int               `json:"minLength,omitempty"`
	MaxLength            *int               `json:"maxLength,omitempty"`
	MinItems             *int               `json:"minItems,omitempty"`
	MaxItems             *int               `json:"maxItems,omitempty"`
	Minimum              *float64           `json:"minimum,omitempty"`
	Maximum              *float64           `json:"maximum,omitempty"`
}

var nonPortableEscape = regexp.MustCompile(`\\[AzQEPp]`)

type validation struct {
	components         Components
	active, done       map[string]bool
	nodes, scalarBytes int
}

func (v *validation) schemaRef(ref string, depth int) error {
	if depth > 20 {
		return ErrLimit
	}
	name, ok := localName(ref, "schemas")
	s, exists := v.components.Schemas[name]
	if !ok || !exists || v.active[name] {
		return ErrReference
	}
	if v.done[name] {
		return nil
	}
	v.active[name] = true
	err := v.schema(s, depth+1)
	delete(v.active, name)
	if err == nil {
		v.done[name] = true
	}
	return err
}

func positiveBounds(low, high *int) bool {
	return (low == nil || *low >= 0 && *low <= 1<<20) && (high == nil || *high >= 0 && *high <= 1<<20) && (low == nil || high == nil || *low <= *high)
}
func bound(x *float64) bool { return x == nil || !math.IsNaN(*x) && !math.IsInf(*x, 0) }

// Compare against the base-10 value that encoding/json publishes, not the
// binary floating-point approximation carried by the Go DSL.
func decimalBound(n float64) *big.Rat {
	b, _ := new(big.Rat).SetString(strconv.FormatFloat(n, 'g', -1, 64))
	return b
}

func (s *Schema) scalar(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || len(raw) > 256 || !json.Valid(raw) {
		return "", false
	}
	var identity string
	switch s.Type {
	case "string":
		var str string
		raw = json.RawMessage(strings.TrimSpace(string(raw)))
		if raw[0] != '"' || json.Unmarshal(raw, &str) != nil || !publicText(str, 240) {
			return "", false
		}
		n := utf8.RuneCountInString(str)
		if s.MinLength != nil && n < *s.MinLength || s.MaxLength != nil && n > *s.MaxLength {
			return "", false
		}
		if s.Pattern != "" {
			p, e := regexp.Compile(s.Pattern)
			if e != nil || !p.MatchString(str) {
				return "", false
			}
		}
		identity = str
	case "integer", "number":
		literal := strings.ToLower(strings.TrimSpace(string(raw)))
		if literal[0] != '-' && (literal[0] < '0' || literal[0] > '9') {
			return "", false
		}
		if e := strings.IndexByte(literal, 'e'); e >= 0 {
			exp, err := strconv.Atoi(literal[e+1:])
			if err != nil || exp < -256 || exp > 256 {
				return "", false
			}
		}
		n, ok := new(big.Rat).SetString(literal)
		if !ok || s.Type == "integer" && !n.IsInt() {
			return "", false
		}
		if s.Minimum != nil && n.Cmp(decimalBound(*s.Minimum)) < 0 ||
			s.Maximum != nil && n.Cmp(decimalBound(*s.Maximum)) > 0 {
			return "", false
		}
		if s.Format == "int32" && (!n.Num().IsInt64() || n.Num().Int64() < math.MinInt32 || n.Num().Int64() > math.MaxInt32) ||
			s.Format == "int64" && !n.Num().IsInt64() {
			return "", false
		}
		identity = n.RatString()
	case "boolean":
		identity = strings.TrimSpace(string(raw))
		if identity != "true" && identity != "false" {
			return "", false
		}
	default:
		return "", false
	}
	return identity, true
}
func (v *validation) schema(s *Schema, depth int) error {
	v.nodes++
	if v.nodes > 4096 || depth > 20 {
		return ErrLimit
	}
	if s == nil {
		return ErrSchema
	}
	if s.Ref != "" {
		only := Schema{Ref: s.Ref}
		// This compares named keyword presence without walking pointers.
		if !s.onlyRef(only.Ref) {
			return ErrReference
		}
		return v.schemaRef(s.Ref, depth)
	}
	if len(s.Properties) > 64 || len(s.Required) > 64 || len(s.Enum) > 32 || len(s.Examples) > 8 {
		return ErrLimit
	}
	if s.Type != "object" && (len(s.Properties) > 0 || len(s.Required) > 0 || s.AdditionalProperties != nil) ||
		s.Type != "array" && (s.Items != nil || s.MinItems != nil || s.MaxItems != nil) ||
		s.Type != "string" && (s.Pattern != "" || s.MinLength != nil || s.MaxLength != nil) ||
		s.Type != "number" && s.Type != "integer" && (s.Minimum != nil || s.Maximum != nil) {
		return ErrSchema
	}
	switch s.Type {
	case "object":
		for _, k := range keys(s.Properties) {
			if !identifier.MatchString(k) {
				return ErrSchema
			}
			if err := v.schema(s.Properties[k], depth+1); err != nil {
				return err
			}
		}
		names := map[string]bool{}
		for _, n := range s.Required {
			if _, ok := s.Properties[n]; !ok || names[n] {
				return ErrSchema
			}
			names[n] = true
		}
		if s.Format != "" {
			return ErrSchema
		}
	case "array":
		if s.Format != "" || !positiveBounds(s.MinItems, s.MaxItems) {
			return ErrSchema
		}
		if err := v.schema(s.Items, depth+1); err != nil {
			return err
		}
	case "string":
		switch s.Format {
		case "", "date", "date-time", "uuid", "email", "uri", "uri-reference":
		default:
			return ErrSchema
		}
		if !positiveBounds(s.MinLength, s.MaxLength) || len(s.Pattern) > 256 {
			return ErrSchema
		}
		if _, err := regexp.Compile(s.Pattern); err != nil || strings.Contains(s.Pattern, "(?") ||
			strings.Contains(s.Pattern, "[:") || nonPortableEscape.MatchString(s.Pattern) {
			return ErrSchema
		}
	case "integer":
		if s.Format != "" && s.Format != "int32" && s.Format != "int64" {
			return ErrSchema
		}
	case "number":
		if s.Format != "" && s.Format != "float" && s.Format != "double" {
			return ErrSchema
		}
	case "boolean":
		if s.Format != "" {
			return ErrSchema
		}
	default:
		return ErrSchema
	}
	if !bound(s.Minimum) || !bound(s.Maximum) || s.Minimum != nil && s.Maximum != nil && *s.Minimum > *s.Maximum {
		return ErrSchema
	}
	v.scalarBytes += len(s.Pattern) + len(s.Default)
	for _, raw := range s.Enum {
		v.scalarBytes += len(raw)
	}
	for _, raw := range s.Examples {
		v.scalarBytes += len(raw)
	}
	if v.scalarBytes > MaxDocumentBytes/2 {
		return ErrLimit
	}
	seen := map[string]bool{}
	for _, raw := range s.Enum {
		id, ok := s.scalar(raw)
		if !ok || seen[id] {
			return ErrSchema
		}
		seen[id] = true
	}
	check := func(raw json.RawMessage) bool { id, ok := s.scalar(raw); return ok && (len(seen) == 0 || seen[id]) }
	if len(s.Default) != 0 && !check(s.Default) {
		return ErrSchema
	}
	for _, raw := range s.Examples {
		if !check(raw) {
			return ErrSchema
		}
	}
	return nil
}
func (s *Schema) onlyRef(ref string) bool {
	return ref != "" && s.Type == "" && s.Format == "" && len(s.Properties) == 0 && len(s.Required) == 0 && s.AdditionalProperties == nil &&
		s.Items == nil && len(s.Enum) == 0 && len(s.Default) == 0 && len(s.Examples) == 0 && s.Pattern == "" && s.MinLength == nil &&
		s.MaxLength == nil && s.MinItems == nil && s.MaxItems == nil && s.Minimum == nil && s.Maximum == nil
}
