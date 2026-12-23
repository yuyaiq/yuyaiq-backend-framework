package main

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"os"
	"strings"
	"testing"
)

func multiInput(t *testing.T, name string) (registry, backendSpec) {
	t.Helper()
	var r registry
	if err := decode(bytes.NewReader(catalog), &r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("backend-fixtures/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := readBackend(r, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return r, s
}
func withResourceName(r backendResource, name string) backendResource {
	r.Name = name
	r.Operations = make(map[string]string, len(operations))
	for _, op := range operations {
		r.Operations[op] = name + "." + op
	}
	return r
}
func multiEncode(t *testing.T, s backendSpec) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestMultiComposition(t *testing.T) {
	for _, name := range []string{"multi-inventory", "multi-scheduling", "eight"} {
		t.Run(name, func(t *testing.T) {
			fixture := name
			if name == "eight" {
				fixture = "multi-scheduling"
			}
			r, s := multiInput(t, fixture)
			if name == "eight" {
				for _, n := range []string{"session", "reservation", "venue", "agenda", "speaker", "track"} {
					s.Resources = append(s.Resources, withResourceName(s.Resources[1], n))
				}
			}
			_, p, err := readBackend(r, bytes.NewReader(multiEncode(t, s)))
			if err != nil {
				t.Fatal(err)
			}
			plan := makeBackendPlan(s, p)
			one, err := renderBackend(plan)
			if err != nil {
				t.Fatal(err)
			}
			two, err := renderBackend(plan)
			if err != nil {
				t.Fatal(err)
			}
			for path, b := range one {
				if !bytes.Equal(b, two[path]) {
					t.Fatalf("non-deterministic rendering: %s", path)
				}
				if strings.HasSuffix(path, ".go") {
					if _, e := parser.ParseFile(token.NewFileSet(), path, b, parser.AllErrors); e != nil {
						t.Fatal(e)
					}
				}
			}
			var doc struct {
				Info  map[string]string
				Paths map[string]map[string]struct {
					OperationID string
					Action      string `json:"x-ybf-authorization-action"`
					Parameters  []struct{ Name string }
				}
				Components struct{ Schemas map[string]json.RawMessage }
			}
			if err := json.Unmarshal(one["openapi.json"], &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Info["x-yuyaiq-contract"] != multiResourceContract || len(doc.Paths) != 2*len(s.Resources) || len(doc.Components.Schemas) != 1+4*len(s.Resources) {
				t.Fatal("incomplete API")
			}
			ids := map[string]bool{}
			for _, res := range s.Resources {
				paths := doc.Paths[res.URL()]
				item := doc.Paths[res.URL()+"/{id}"]
				if len(paths) != 2 || len(item) != 3 {
					t.Fatalf("wrong methods: %s", res.Name)
				}
				for i, op := range []string{"list", "get", "create", "update", "delete"} {
					entry := []struct {
						p string
						m string
					}{{res.URL(), "get"}, {res.URL() + "/{id}", "get"}, {res.URL(), "post"}, {res.URL() + "/{id}", "patch"}, {res.URL() + "/{id}", "delete"}}[i]
					h := doc.Paths[entry.p][entry.m]
					if h.OperationID == "" || ids[h.OperationID] || h.Action != res.Operations[op] {
						t.Fatalf("operation collision or authority mismatch: %s/%s", res.Name, op)
					}
					ids[h.OperationID] = true
				}
				search := false
				for _, x := range paths["get"].Parameters {
					search = search || x.Name == "search"
				}
				if search != res.Searchable() {
					t.Fatal("search leaked between resources")
				}
			}
			var walk func(any)
			walk = func(v any) {
				switch x := v.(type) {
				case map[string]any:
					for k, z := range x {
						if k == "$ref" {
							ref, ok := z.(string)
							if !ok {
								t.Fatal("non-string reference")
							}
							key, ok := strings.CutPrefix(ref, "#/components/schemas/")
							if !ok || doc.Components.Schemas[key] == nil {
								t.Fatalf("unresolved reference: %s", ref)
							}
						} else {
							walk(z)
						}
					}
				case []any:
					for _, z := range x {
						walk(z)
					}
				}
			}
			var raw any
			if err := json.Unmarshal(one["openapi.json"], &raw); err != nil {
				t.Fatal(err)
			}
			walk(raw)
		})
	}
}
func TestMultiRejectedBeforePublication(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*backendSpec)
	}{
		{"one", func(s *backendSpec) { s.Resources = s.Resources[:1] }},
		{"nine", func(s *backendSpec) {
			for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
				s.Resources = append(s.Resources, withResourceName(s.Resources[0], n))
			}
		}},
		{"historical-single", func(s *backendSpec) { s.Contract = genericResourceContract }},
		{"warehouse-reserved", func(s *backendSpec) { s.Resources[1] = withResourceName(s.Resources[1], "warehouse") }},
		{"duplicate-route-table", func(s *backendSpec) { s.Resources[1] = withResourceName(s.Resources[1], s.Resources[0].Name) }},
		{"unapproved-case-alias", func(s *backendSpec) {
			s.Resources[1] = withResourceName(s.Resources[1], strings.ToUpper(s.Resources[0].Name))
		}},
		{"schema-type-suffix-alias", func(s *backendSpec) { s.Resources[1] = withResourceName(s.Resources[1], s.Resources[0].Name+"create") }},
		{"missing-operation", func(s *backendSpec) { delete(s.Resources[1].Operations, "update") }},
		{"authority-collision", func(s *backendSpec) { s.Resources[1].Operations["get"] = s.Resources[0].Operations["get"] }},
		{"authority-wrong-resource", func(s *backendSpec) { s.Resources[1].Operations["get"] = "unrelated.get" }},
		{"unapproved-type", func(s *backendSpec) { s.Resources[1].Fields[0].Type = "decimal" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s := multiInput(t, "multi-scheduling")
			tc.change(&s)
			root := t.TempDir()
			existing := root + "/existing"
			if err := os.WriteFile(existing, []byte("untouched"), 0600); err != nil {
				t.Fatal(err)
			}
			e := runBackend(r, []string{"generate", root, root + "/not-a-proxy"}, bytes.NewReader(multiEncode(t, s)), io.Discard)
			if e == nil || strings.Contains(e.Error(), "proxy") {
				t.Fatalf("expected contract rejection, got %v", e)
			}
			files, err := os.ReadDir(root)
			if err != nil || len(files) != 1 || files[0].Name() != "existing" {
				t.Fatal("invalid contract changed destination")
			}
			b, err := os.ReadFile(existing)
			if err != nil || string(b) != "untouched" {
				t.Fatal("existing content changed")
			}
		})
	}
}
