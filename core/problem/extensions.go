package problem

import "strings"

// ExtensionKind is the JSON scalar type permitted by a rule.
type ExtensionKind uint8

const (
	BooleanExtension ExtensionKind = iota + 1
	IntegerExtension
	EnumExtension
)

// ExtensionRule allowlists one member and its type. Values is required only
// for EnumExtension and contains explicitly approved strings.
type ExtensionRule struct {
	Name   string
	Kind   ExtensionKind
	Values []string
}

type extensionRule struct {
	kind   ExtensionKind
	values map[string]struct{}
}

// Extension is an opaque scalar selected with ExtBool, ExtInt or ExtEnum.
type Extension struct {
	name string
	kind ExtensionKind
	b    bool
	i    int64
	s    string
}

func ExtBool(name string, value bool) Extension {
	return Extension{name: name, kind: BooleanExtension, b: value}
}
func ExtInt(name string, value int64) Extension {
	return Extension{name: name, kind: IntegerExtension, i: value}
}
func ExtEnum(name, value string) Extension {
	return Extension{name: name, kind: EnumExtension, s: value}
}

func reserved(name string) bool {
	switch strings.ToLower(name) {
	case "type", "title", "status", "code", "detail", "instance", "correlationid", "errors":
		return true
	default:
		return false
	}
}

func compileExtensions(rules []ExtensionRule) (map[string]extensionRule, bool) {
	if len(rules) > MaxExtensions {
		return nil, false
	}
	out := make(map[string]extensionRule, len(rules))
	names := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		if len(r.Name) > 32 || !memberName.MatchString(r.Name) || reserved(r.Name) {
			return nil, false
		}
		name := strings.ToLower(r.Name)
		if _, found := names[name]; found {
			return nil, false
		}
		names[name] = struct{}{}
		e := extensionRule{kind: r.Kind}
		switch r.Kind {
		case BooleanExtension, IntegerExtension:
			if len(r.Values) != 0 {
				return nil, false
			}
		case EnumExtension:
			if len(r.Values) == 0 || len(r.Values) > 16 {
				return nil, false
			}
			e.values = make(map[string]struct{}, len(r.Values))
			for _, value := range r.Values {
				if !publicText(value, 64) {
					return nil, false
				}
				if _, found := e.values[value]; found {
					return nil, false
				}
				e.values[value] = struct{}{}
			}
		default:
			return nil, false
		}
		out[r.Name] = e
	}
	return out, true
}
