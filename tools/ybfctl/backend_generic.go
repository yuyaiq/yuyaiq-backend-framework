package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const (
	genericResourceContract = "resource-crud/1"
	multiResourceContract   = "multi-resource-crud/1"
)

func (s backendSpec) Multi() bool   { return s.Contract == multiResourceContract || s.Relational() }
func (s backendSpec) Generic() bool { return s.Contract == genericResourceContract || s.Multi() }

func (s backendSpec) Searchable() bool {
	for _, r := range s.Resources {
		if r.Searchable() {
			return true
		}
	}
	return false
}

// V1 reuses the connected transport under an explicit, single-resource
// declaration. The Warehouse variants keep their original contracts.
func validateGenericResource(s backendSpec) error {
	if s.Multi() {
		if len(s.Resources) < 2 || len(s.Resources) > 8 {
			return fmt.Errorf("%s requires two to eight non-Warehouse resources", s.Contract)
		}
	} else if len(s.Resources) != 1 || s.Resources[0].Name == "warehouse" {
		return fmt.Errorf("%s requires one non-Warehouse resource", s.Contract)
	}
	for _, r := range s.Resources {
		if err := validateGenericOperations(s.Contract, r); err != nil {
			return err
		}
	}
	if s.Multi() {
		return validateMultiNames(s.Resources)
	}
	return nil
}

func validateGenericOperations(contract string, r backendResource) error {
	if r.Name == "warehouse" {
		return fmt.Errorf("%s does not support Warehouse resources", contract)
	}
	if len(r.Operations) != len(operations) {
		return fmt.Errorf("%s requires list, get, create, update and delete", contract)
	}
	for _, op := range operations {
		if r.Operations[op] != r.Name+"."+op {
			return fmt.Errorf("%s requires resource-scoped authority actions", contract)
		}
	}
	for _, f := range r.Fields {
		if !f.Required {
			return fmt.Errorf("%s supports required fields only", contract)
		}
	}
	return nil
}

// Keep independent namespaces for routes, relations and code generators.
func validateMultiNames(resources []backendResource) error {
	namespaces := map[string]map[string]string{}
	claim := func(space, symbol, owner string) error {
		if namespaces[space] == nil {
			namespaces[space] = map[string]string{}
		}
		key := strings.ToLower(symbol)
		if prior, exists := namespaces[space][key]; exists {
			return fmt.Errorf("generated %s collision for resources %q and %q: %q", space, prior, owner, symbol)
		}
		namespaces[space][key] = owner
		return nil
	}
	for _, r := range resources {
		name := r.Go()
		for _, suffix := range []string{"", "Create", "Update", "Page"} {
			if err := claim("OpenAPI schema and Go type", name+suffix, r.Name); err != nil {
				return err
			}
		}
		for _, op := range operations {
			symbol := title(op) + name
			if err := claim("operation", symbol, r.Name); err != nil {
				return err
			}
			if op != "create" {
				if err := claim("OpenAPI schema and Go type", symbol+"Params", r.Name); err != nil {
					return err
				}
			}
		}
		if err := claim("route", r.URL(), r.Name); err != nil {
			return err
		}
		if err := claim("table", r.SQL(), r.Name); err != nil {
			return err
		}
	}
	return nil
}

type resourceCase struct{ Name, Field, Raw string }

func resourceJSON(r backendResource, upper bool) string {
	v := map[string]any{}
	for _, f := range r.Fields {
		switch f.Type {
		case "string":
			n := 0
			if f.MinLength != nil {
				n = *f.MinLength
			}
			if upper {
				v[f.Name] = strings.Repeat("é", *f.MaxLength)
			} else {
				v[f.Name] = strings.Repeat("a", n)
			}
		case "integer":
			v[f.Name] = *f.Minimum
			if upper {
				v[f.Name] = *f.Maximum
			}
		case "boolean":
			v[f.Name] = upper
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func resourceLower(r backendResource) string { return resourceJSON(r, false) }
func resourceUpper(r backendResource) string { return resourceJSON(r, true) }

// Cases store a single field edit, not a full DTO per case. This keeps
// generated test source bounded also for maximal declarations.
func resourceCases(r backendResource) []resourceCase {
	out := []resourceCase{{"unknown-property", "undeclared_property", "0"}, {"tenant-in-body", "tenant_id", "2"}, {"id-in-body", "id", `"42"`}}
	for _, f := range r.Fields {
		add := func(n, raw string) { out = append(out, resourceCase{f.Name + "-" + n, f.Name, raw}) }
		stringValue := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		add("missing", "")
		add("null", "null")
		switch f.Type {
		case "string":
			add("type", "false")
			add("nul", "\"\\u0000\"")
			add("surrogate", "\"\\uD800\"")
			add("above-max", stringValue(strings.Repeat("é", *f.MaxLength+1)))
			if f.MinLength != nil && *f.MinLength > 0 {
				add("below-min", stringValue(strings.Repeat("é", *f.MinLength-1)))
			}
		case "integer":
			add("type", `"1"`)
			add("fractional", "1.5")
			add("below-min", fmt.Sprint(*f.Minimum-1))
			add("above-max", fmt.Sprint(*f.Maximum+1))
		case "boolean":
			add("type", `"false"`)
		}
	}
	return out
}

// Only a singleton unique domain prevents two fixtures in the same tenant.
func (r backendResource) CanCreateTwo() bool {
	for _, f := range r.Fields {
		if f.Unique && f.Type == "integer" && *f.Minimum == *f.Maximum {
			return false
		}
	}
	return true
}

func (r backendResource) SortProbe() string {
	for _, f := range r.Fields {
		if f.Type != "integer" || *f.Minimum != *f.Maximum {
			return f.Name
		}
	}
	return r.Fields[0].Name
}

func (r backendResource) SortProbeDistinct() bool {
	for _, f := range r.Fields {
		if f.Type != "integer" || *f.Minimum != *f.Maximum {
			return true
		}
	}
	return false
}
